package catalogs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/fetch"
)

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// write signs a catalog of one islet, its file beside it, in dir.
func write(t *testing.T, dir string, key ed25519.PrivateKey, generated time.Time, body []byte) catalog.Catalog {
	t.Helper()
	c := catalog.Catalog{Format: catalog.Format, Publisher: "osixia", Name: "Osixia", Generated: generated, Items: []catalog.Item{{
		ID: "perso", Name: "Perso", Version: "1", System: "linux", Architecture: "amd64", Size: int64(len(body)), SHA256: sha(body),
		Parts: []catalog.Part{{Size: int64(len(body)), SHA256: sha(body), URLs: []string{"perso.atoll"}}}}}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{catalog.File: raw, catalog.SignatureFile: catalog.Sign(raw, key), "perso.atoll": body} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func keys(t *testing.T) (ed25519.PrivateKey, []isletfile.Key) {
	public, private, _ := ed25519.GenerateKey(nil)
	return private, []isletfile.Key{{Publisher: "osixia", Public: public}}
}

// A catalog in a folder is read, and its file given, checked as it is read.
func TestFolder(t *testing.T) {
	dir := t.TempDir()
	key, trusted := keys(t)
	write(t, dir, key, time.Now().UTC().Truncate(time.Second), []byte("le fichier de l’îlot"))
	c := &Catalogs{State: t.TempDir()}
	src := Source{Dir: dir, Keys: trusted}
	got, err := c.Read(context.Background(), src)
	if err != nil || len(got.Items) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	f, done, err := c.Open(context.Background(), src, got.Items[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if b, err := io.ReadAll(f); err != nil || string(b) != "le fichier de l’îlot" {
		t.Fatalf("%q %v", b, err)
	}
	f.Close()
	// Changed after the catalog was signed: refused at its end.
	os.WriteFile(filepath.Join(dir, "perso.atoll"), []byte("un autre fichier de l’îlo"), 0o600)
	f, _, err = c.Open(context.Background(), src, got.Items[0], nil)
	if err == nil {
		_, err = io.ReadAll(f)
		f.Close()
	}
	if !errors.Is(err, ErrFile) {
		t.Fatalf("changed: %v", err)
	}
	// Signed by another key: refused.
	other, _ := keys(t)
	write(t, dir, other, time.Now(), []byte("x"))
	if _, err := (&Catalogs{State: t.TempDir()}).Read(context.Background(), src); !errors.Is(err, ErrRefused) {
		t.Fatalf("another key: %v", err)
	}
}

// A server is read through osixia-atoll-fetch: the catalog it serves is
// taken, an older one too, as a pull of Docker; one that serves none leaves
// the one read before.
func TestServer(t *testing.T) {
	served := t.TempDir()
	key, trusted := keys(t)
	now := time.Now().UTC().Truncate(time.Second)
	write(t, served, key, now, []byte("v2"))
	answering := true
	c := &Catalogs{State: t.TempDir(), download: func(_ context.Context, path string, r fetch.Request, _ func(fetch.Report)) error {
		if !answering {
			return fetch.ErrReason(fetch.ReasonNetwork)
		}
		if r.Index != nil {
			b, err := os.ReadFile(filepath.Join(served, filepath.Base(r.Index.URL)))
			if err != nil {
				return err
			}
			return os.WriteFile(path, b, 0o600)
		}
		b, _ := os.ReadFile(filepath.Join(served, filepath.Base(r.Parts[0].URLs[0])))
		return os.WriteFile(path, b, 0o600)
	}}
	src := Source{URL: "https://atoll.example.org/catalog.json", Keys: trusted}
	got, err := c.Read(context.Background(), src)
	if err != nil || !got.Generated.Equal(now) {
		t.Fatalf("%+v %v", got, err)
	}
	// An older one, signed, is taken: the signature gives the trust.
	older := now.Add(-time.Hour)
	write(t, served, key, older, []byte("v1"))
	c.read = nil
	if got, err := c.Read(context.Background(), src); err != nil || !got.Generated.Equal(older) || got.Items[0].SHA256 != sha([]byte("v1")) {
		t.Fatalf("older: %+v %v", got, err)
	}
	// No answer: the one kept, read again from the disk.
	answering = false
	// An update check must try the server even with a recent catalog in
	// memory. The saved version remains visible but the check failed.
	if s, err := c.ReadForUpdate(t.Context(), src); err != nil || !s.Fallback || !s.Catalog.Generated.Equal(older) {
		t.Fatalf("offline update: %+v %v", s, err)
	}
	c2 := &Catalogs{State: c.State, download: c.download}
	if got, err := c2.Read(context.Background(), src); err != nil || !got.Generated.Equal(older) {
		t.Fatalf("offline: %+v %v", got, err)
	}
	// A download of a file, removed by done.
	answering = true
	write(t, served, key, now.Add(time.Hour), []byte("v3"))
	if s, err := c.ReadForUpdate(t.Context(), src); err != nil || s.Fallback || !s.Catalog.Generated.Equal(now.Add(time.Hour)) {
		t.Fatalf("online update: %+v %v", s, err)
	}
	got, _ = c.Read(context.Background(), src)
	f, done, err := c.Open(context.Background(), src, got.Items[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(f); string(b) != "v3" {
		t.Fatalf("%q", b)
	}
	f.Close()
	done()
	if entries, _ := os.ReadDir(filepath.Join(c.State, "downloads")); len(entries) != 0 {
		t.Errorf("%d downloads left", len(entries))
	}
}

// The file must be what the catalog announced, signed by its publisher.
func TestExpect(t *testing.T) {
	c := catalog.Catalog{Publisher: "osixia"}
	base := &isletfile.Parent{Name: "Debian", Version: "13", SHA256: strings.Repeat("b", 64), Capacity: 1 << 30}
	it := catalog.Item{Name: "Perso", Version: "1", System: "linux", Architecture: "amd64", From: base}
	m := isletfile.Manifest{Name: "Perso", Version: "1", System: "linux", Architecture: "amd64", Publisher: &isletfile.Publisher{ID: "osixia", Islet: "perso"}, From: &isletfile.Parent{Name: "Debian", Version: "13", SHA256: strings.Repeat("b", 64), Capacity: 1 << 30}}
	if err := Expect(c, it)(m, true); err != nil {
		t.Fatal(err)
	}
	if Expect(c, it)(m, false) == nil {
		t.Error("unverified accepted")
	}
	other := m
	other.Publisher = &isletfile.Publisher{ID: "quelqu-un", Islet: "perso"}
	if Expect(c, it)(other, true) == nil {
		t.Error("another publisher accepted")
	}
	named := it
	named.Islet = "perso"
	if err := Expect(c, named)(m, true); err != nil {
		t.Fatalf("the islet the catalog names refused: %v", err)
	}
	named.Islet = "internet"
	if Expect(c, named)(m, true) == nil {
		t.Error("another islet of the publisher accepted")
	}
	other = m
	other.Version = "2"
	if Expect(c, it)(other, true) == nil {
		t.Error("another version accepted")
	}
	other = m
	other.From = &isletfile.Parent{Name: "Debian", Version: "13", SHA256: strings.Repeat("c", 64), Capacity: 1 << 30}
	if Expect(c, it)(other, true) == nil {
		t.Error("another base accepted")
	}
	// The catalog tells what the file forbids, before it is added.
	other = m
	other.Wishes.NoRemoval = true
	if Expect(c, it)(other, true) == nil {
		t.Error("a removal forbidden, not told, accepted")
	}
	told := it
	told.NoRemoval = true
	if err := Expect(c, told)(other, true); err != nil {
		t.Fatalf("a removal forbidden, told: %v", err)
	}
	other.Wishes.Backups, other.Wishes.NoReset = true, true
	if Expect(c, told)(other, true) == nil {
		t.Error("a reset forbidden, not told, accepted")
	}
}

// Only the last version of each islet is proposed.
func TestLatest(t *testing.T) {
	c := catalog.Catalog{Items: []catalog.Item{{ID: "debian-13", Architecture: "amd64", Version: "1"}, {ID: "perso", Architecture: "amd64", Version: "1"}, {ID: "perso", Architecture: "amd64", Version: "2"}}}
	got := Latest(c, "amd64")
	if len(got) != 2 || got[0].ID != "debian-13" || got[1].Version != "2" {
		t.Fatalf("%+v", got)
	}
}

// A catalog on a key is read through osixia-atoll-agent by parts, its file given
// checked, never a name out of its folder.
func TestKey(t *testing.T) {
	dir := t.TempDir()
	key, trusted := keys(t)
	body := bytes.Repeat([]byte("îlot "), 60000)
	write(t, dir, key, time.Now().UTC().Truncate(time.Second), body)
	var asked []string
	c := &Catalogs{State: t.TempDir(), ReadKey: func(_ context.Context, busID, p string, offset uint64, length uint32) ([]byte, error) {
		asked = append(asked, p)
		folder, name := filepath.Split(p)
		if busID != "1-2" || folder != "sda1/catalogue/" {
			return nil, os.ErrNotExist
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || offset >= uint64(len(b)) {
			return nil, err
		}
		return b[offset:min(uint64(len(b)), offset+uint64(length))], nil
	}}
	src := Source{Key: &KeyDir{BusID: "1-2", Dir: "sda1/catalogue"}, Keys: trusted}
	got, err := c.Read(context.Background(), src)
	if err != nil || len(got.Items) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	f, _, err := c.Open(context.Background(), src, got.Items[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("%d %v", len(b), err)
	}
	if _, ok := keyName(src.Key, "../secret"); ok {
		t.Fatal("out of the folder")
	}
	// Shorter on the key than the catalog says: refused.
	os.WriteFile(filepath.Join(dir, "perso.atoll"), body[:100], 0o600)
	f, _, _ = c.Open(context.Background(), src, got.Items[0], nil)
	if _, err := io.ReadAll(f); err == nil {
		t.Fatal("a short file accepted")
	}
}

// computerReader reads the catalogs of the computer as osixia-atoll-agent
// gives them: "N/NAME", N the folder of dirs.
func computerReader(dirs []string, asked *int) func(context.Context, string, string, uint64, uint32) ([]byte, error) {
	return func(_ context.Context, busID, p string, offset uint64, length uint32) ([]byte, error) {
		*asked++
		index, name, _ := strings.Cut(p, "/")
		n, err := strconv.Atoi(index)
		if busID != installmedia.KeptCatalogsBus || err != nil || n >= len(dirs) {
			return nil, os.ErrNotExist
		}
		b, err := os.ReadFile(filepath.Join(dirs[n], name))
		if err != nil || offset >= uint64(len(b)) {
			return nil, err
		}
		return b[offset:min(uint64(len(b)), offset+uint64(length))], nil
	}
}

// The catalogs kept with the organization file are found in their order,
// read as on a key, with no more trust: signed by another key, refused; read
// again without the network.
func TestComputerCatalogs(t *testing.T) {
	key, trusted := keys(t)
	other, _ := keys(t)
	signed, unsigned := t.TempDir(), t.TempDir()
	write(t, signed, key, time.Now().UTC().Truncate(time.Second), []byte("l’îlot de l’organisation"))
	write(t, unsigned, other, time.Now().UTC().Truncate(time.Second), []byte("un autre"))
	asked := 0
	c := &Catalogs{State: t.TempDir(), ReadKey: computerReader([]string{signed, unsigned}, &asked)}
	found := c.ComputerCatalogs(context.Background())
	if len(found) != 2 || !found[0].Computer() || found[0].Dir != "0" || found[1].Dir != "1" {
		t.Fatalf("%+v", found)
	}
	// Asked until the first missing.
	if asked != 3 {
		t.Fatalf("asked %d", asked)
	}
	src := Source{Key: found[0], Keys: trusted}
	got, err := c.Read(context.Background(), src)
	if err != nil || len(got.Items) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	f, done, err := c.Open(context.Background(), src, got.Items[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if b, err := io.ReadAll(f); err != nil || string(b) != "l’îlot de l’organisation" {
		t.Fatalf("%q %v", b, err)
	}
	if kept, err := c.ReadKept(context.Background(), src); err != nil || len(kept.Catalog.Items) != 1 {
		t.Fatalf("kept: %+v %v", kept, err)
	}
	if _, err := c.Read(context.Background(), Source{Key: found[1], Keys: trusted}); !errors.Is(err, ErrRefused) {
		t.Fatalf("another key: %v", err)
	}
	// None without the agent, nor without the folder.
	if got := (&Catalogs{}).ComputerCatalogs(context.Background()); got != nil {
		t.Fatalf("%+v", got)
	}
	if got := (&Catalogs{ReadKey: computerReader(nil, &asked)}).ComputerCatalogs(context.Background()); got != nil {
		t.Fatalf("%+v", got)
	}
	if (&KeyDir{BusID: "1-2", Dir: "0"}).Computer() {
		t.Fatal("a key taken for the computer")
	}
}

func TestArchitectureSelectionAndManifest(t *testing.T) {
	c := catalog.Catalog{Publisher: "osixia", Items: []catalog.Item{
		{ID: "debian", Architecture: "amd64", Version: "1"},
		{ID: "debian", Architecture: "arm64", Version: "2"},
	}}
	if got := Latest(c, "amd64"); len(got) != 1 || got[0].Version != "1" {
		t.Fatalf("amd64: %+v", got)
	}
	if got := Latest(c, "arm64"); len(got) != 1 || got[0].Version != "2" {
		t.Fatalf("arm64: %+v", got)
	}
	if got := Latest(c, "unknown"); len(got) != 0 {
		t.Fatalf("unknown: %+v", got)
	}
	it := c.Items[0]
	m := isletfile.Manifest{Version: "1", Architecture: "arm64", Publisher: &isletfile.Publisher{ID: "osixia"}}
	if Expect(c, it)(m, true) == nil {
		t.Fatal("another architecture accepted")
	}
	c.Items[0].From = &isletfile.Parent{SHA256: "disk", Version: "2"}
	c.Items[1].Disk = "disk"
	if _, ok := ParentOf(c, c.Items[0]); ok {
		t.Fatal("parent of another architecture accepted")
	}
}

func TestPreferredArchitecture(t *testing.T) {
	c := catalog.Catalog{Items: []catalog.Item{
		{ID: "internet", System: "linux", Architecture: "amd64", Version: "1"},
		{ID: "internet", System: "linux", Architecture: "arm64", Version: "2"},
		{ID: "arm-only", System: "linux", Architecture: "arm64", Version: "1"},
		{ID: "windows-arm", System: "windows", Architecture: "arm64", Version: "1"},
	}}
	got := Preferred(c, "amd64")
	if len(got) != 2 || got[0].ID != "internet" || got[0].Architecture != "amd64" || got[1].ID != "arm-only" {
		t.Fatalf("proposals: %+v", got)
	}
}

func TestDiscoverPersonalCatalog(t *testing.T) {
	dir := t.TempDir()
	key, keys := keys(t)
	write(t, dir, key, time.Now().UTC().Truncate(time.Second), []byte("file"))
	pub := hex.EncodeToString(keys[0].Public)
	pin := strings.Repeat("a", 64)
	private := false
	c := &Catalogs{State: t.TempDir(), download: func(_ context.Context, path string, r fetch.Request, report func(fetch.Report)) error {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		if r.Peer == nil || r.Peer.Host != "example.org" {
			t.Fatal("missing peer")
		}
		if r.Peer.Pin == "" {
			if r.Auth != nil || r.Index.URL != "https://example.org/catalog.json" {
				t.Fatal("unsafe discovery")
			}
			report(fetch.Report{Pin: pin})
			if private {
				return fetch.ErrReason(fetch.ReasonPrivate)
			}
		} else if r.Peer.Pin != pin {
			return fetch.ErrReason(fetch.ReasonIdentity)
		}
		if private && r.Auth == nil {
			return fetch.ErrReason(fetch.ReasonPrivate)
		}
		name := filepath.Base(r.Index.URL)
		if name == catalog.PublicFile {
			return os.WriteFile(path, []byte(pub), 0600)
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0600)
	}}
	const address = "https://example.org/catalog.json"
	d, err := c.Discover(t.Context(), address, "", "")
	if err != nil || d.Private || d.Pin != pin || !bytes.Equal(d.Key, keys[0].Public) || len(d.Catalog.Items) != 1 {
		t.Fatalf("public: %v", err)
	}
	private = true
	if _, err := c.Discover(t.Context(), address, "", "example"); err == nil {
		t.Fatal("token before confirmation")
	}
	d, err = c.Discover(t.Context(), address, "", "")
	if err != nil || !d.Private || d.Pin != pin || d.Key != nil {
		t.Fatalf("challenge: %v", err)
	}
	d, err = c.Discover(t.Context(), address, d.Pin, "example")
	if err != nil || d.Private {
		t.Fatalf("private: %v", err)
	}
	if err := c.SetPinnedToken(address, pin, d.Key, "example"); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("b", 64)
	if c.PinnedToken(address, pin, d.Key) != "example" || c.PinnedToken(address, other, d.Key) != "" || c.PinnedToken(address, pin, []byte("other")) != "" {
		t.Fatal("credential crossed identity")
	}
	if _, err := c.Discover(t.Context(), address, other, "example"); !errors.Is(err, ErrIdentity) {
		t.Fatal(err)
	}
	src := Source{URL: address, Keys: keys, ServerPin: pin, Token: "example"}
	original, err := c.Read(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	_, replacement, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, replacement, time.Now().UTC(), []byte("file"))
	if _, _, err := c.Open(t.Context(), src, original.Items[0], nil); !errors.Is(err, ErrIdentity) {
		t.Fatalf("cached listing after publisher rotation: %v", err)
	}
	pub = other
	if _, err := c.Discover(t.Context(), address, pin, "example"); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
}

func TestPublicationCatalog(t *testing.T) {
	dir := t.TempDir()
	key, trusted := keys(t)
	write(t, dir, key, time.Now().UTC().Truncate(time.Second), []byte("file"))
	const address = "https://" + fetch.PublicationHost + "/v1/catalog.json"
	if got, err := CatalogURL("ISLETS.ATOLL.OSIXIA.NET:443"); err != nil || got != address {
		t.Fatal(got, err)
	}
	var reads, downloads int
	src := Source{URL: address, Keys: trusted, Publication: func(context.Context) ([]byte, error) { reads++; return []byte{byte(reads)}, nil }}
	c := &Catalogs{State: t.TempDir(), download: func(_ context.Context, path string, r fetch.Request, _ func(fetch.Report)) error {
		downloads++
		if r.Auth != nil || r.Peer != nil || !bytes.Equal(r.Authorities, []byte{byte(reads)}) || r.Validate() != nil {
			t.Fatal("publication trust not applied")
		}
		name := "perso.atoll"
		if r.Index != nil {
			name = filepath.Base(r.Index.URL)
		} else if len(r.Parts[0].URLs) != 1 {
			t.Fatal("authority available to a mirror")
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		return os.WriteFile(path, data, 0600)
	}}
	got, err := c.Read(t.Context(), src)
	if err != nil || reads != 1 || downloads != 2 {
		t.Fatal(err, reads, downloads)
	}
	item := got.Items[0]
	item.Parts[0].URLs = append(item.Parts[0].URLs, "https://other.example.org/image")
	f, done, err := c.Open(t.Context(), src, item, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	done()
	if reads != 2 || downloads != 3 {
		t.Fatal(reads, downloads)
	}
	src.Publication = func(context.Context) ([]byte, error) { return nil, errors.New("no authorities") }
	if _, err := c.ReadForUpdate(t.Context(), src); !errors.Is(err, ErrPublication) {
		t.Fatal("fallback after authority failure", err)
	}
	if _, _, err := c.Open(t.Context(), src, item, nil); !errors.Is(err, ErrPublication) || downloads != 3 {
		t.Fatal("download after authority failure", err)
	}
}

func TestCatalogCacheScope(t *testing.T) {
	c := &Catalogs{State: t.TempDir(), Tokens: t.TempDir()}
	shared := Source{URL: "https://example.org/catalog.json", Shared: true}
	if c.sourceState(shared) != c.State {
		t.Fatal("anonymous computer catalog kept inside the vault")
	}
	for _, src := range []Source{{URL: shared.URL}, {URL: shared.URL, Shared: true, Token: "example"}} {
		if c.sourceState(src) != c.Tokens || src.id() == shared.id() {
			t.Fatal("private catalog can reuse the computer cache")
		}
	}
}

// Without room, no download begins; when the room goes, it stops and what
// came is not kept.
func TestDownloadRoom(t *testing.T) {
	dir := t.TempDir()
	key, trusted := keys(t)
	content := []byte("an islet file")
	write(t, dir, key, time.Now().UTC().Truncate(time.Second), content)
	gone := agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, "Il manque 1 Go sur cet ordinateur.")
	size := int64(len(content))
	var downloads int
	c := &Catalogs{State: t.TempDir(), download: func(ctx context.Context, path string, r fetch.Request, report func(fetch.Report)) error {
		if r.Index != nil {
			b, err := os.ReadFile(filepath.Join(dir, filepath.Base(r.Index.URL)))
			if err != nil {
				return err
			}
			return os.WriteFile(path, b, 0o600)
		}
		downloads++
		report(fetch.Report{Done: size / 2, Total: size})
		if err := os.WriteFile(path, content[:size/2], 0o600); err != nil {
			return err
		}
		return gone
	}}
	src := Source{URL: "https://example.org/catalog.json", Keys: trusted}
	list, err := c.Read(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	it := list.Items[0]
	var own, common int64
	c.Hold = func(ctx context.Context, o, n int64) (context.Context, *agentclient.RoomHold, error) {
		own, common = o, n
		return ctx, nil, gone
	}
	if _, _, err := c.Open(t.Context(), src, it, nil); !agentclient.NoRoom(err) || downloads != 0 {
		t.Fatalf("%v, %d downloads", err, downloads)
	}
	// The file, its copy checked, the copy kept, all in the space of the
	// person; the last one out of it for the whole computer.
	if own != 3*size || common != 0 {
		t.Fatalf("%d in the space, %d out of it", own, common)
	}
	shared := src
	shared.Shared = true
	if _, _, err := c.Open(t.Context(), shared, it, nil); !agentclient.NoRoom(err) || own != 2*size || common != size {
		t.Fatalf("%v: %d in the space, %d out of it", err, own, common)
	}
	ipc := &roomIPC{}
	agent := &agentclient.Client{IPC: ipc}
	c.Hold = func(ctx context.Context, o, n int64) (context.Context, *agentclient.RoomHold, error) {
		ctx, h, err := agent.HoldRoom(ctx, o, n)
		return ctx, h, err
	}
	// As when the room goes: the cause of the end of the context.
	c.download = func(former func(context.Context, string, fetch.Request, func(fetch.Report)) error) func(context.Context, string, fetch.Request, func(fetch.Report)) error {
		return func(ctx context.Context, path string, r fetch.Request, report func(fetch.Report)) error {
			if err := former(ctx, path, r, report); err != nil {
				ipc.gone.Store(true)
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
	}(c.download)
	if _, _, err := c.Open(t.Context(), src, it, nil); !agentclient.NoRoom(err) || downloads != 1 {
		t.Fatalf("%v, %d downloads", err, downloads)
	}
	left, err := filepath.Glob(filepath.Join(c.sourceState(src), "downloads", "*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("left %v, %v", left, err)
	}
}

// roomIPC is osixia-atoll-agent, whose room goes.
type roomIPC struct{ gone atomic.Bool }

func (r *roomIPC) Call(context.Context, *agentv1.Request) (*agentv1.Response, error) {
	if r.gone.Load() {
		return &agentv1.Response{}, agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, "Il ne reste presque plus de place sur cet ordinateur.")
	}
	return &agentv1.Response{}, nil
}

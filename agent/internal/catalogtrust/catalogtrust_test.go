package catalogtrust

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/distribution"
)

func valid() Catalog {
	return Catalog{URL: "https://atoll.example.org/catalog.json", Publisher: "exemple", Name: "Exemple", ServerPin: strings.Repeat("a", 64), Key: bytes.Repeat([]byte{1}, 32)}
}

// preinstalled replaces the catalogs of this build for a test.
func preinstalled(t *testing.T, list ...Catalog) {
	former := builtins
	builtins = func() []Catalog {
		out := slices.Clone(list)
		for i := range out {
			out[i].Builtin = true
		}
		return out
	}
	t.Cleanup(func() { builtins = former })
}

// space keeps the file of a list as the space of the person would, encoded,
// for the list to be read again.
type space struct {
	t   *testing.T
	raw []byte
}

func (k *space) open() *List {
	f := File{Version: Version}
	if k.raw != nil {
		var err error
		if f, err = Decode(k.raw); err != nil {
			k.t.Fatal(err)
		}
	}
	l, _ := New(f, func(f File) error {
		raw, err := f.Encode()
		k.raw = raw
		return err
	})
	return l
}

// A catalog added is kept, read again, then removed.
func TestAddRemove(t *testing.T) {
	preinstalled(t)
	kept := &space{t: t}
	l := kept.open()
	if err := l.Add(valid()); err != nil {
		t.Fatal(err)
	}
	again := kept.open()
	if len(again.List()) != 1 || again.List()[0].Name != "Exemple" {
		t.Fatalf("%+v", again.List())
	}
	if err := again.Remove(valid().URL); err != nil || len(again.List()) != 0 {
		t.Fatal(err)
	}
	if err := again.Remove(valid().URL); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
}

// Osixia, a publisher or an address twice, an address that is not HTTPS on
// 443, a bad key, beyond Max: refused.
func TestRefused(t *testing.T) {
	preinstalled(t, Catalog{URL: "https://atoll.example.net/catalog.json", Publisher: "officiel", Name: "Officiel", Key: bytes.Repeat([]byte{9}, 32)})
	l := (&space{t: t}).open()
	l.Add(valid())
	for name, change := range map[string]func(*Catalog){
		"official":         func(c *Catalog) { c.Publisher = "officiel"; c.URL = "https://b.example.org/c.json" },
		"official address": func(c *Catalog) { c.Publisher, c.URL = "autre", "https://atoll.example.net/catalog.json" },
		"publisher":        func(c *Catalog) { c.URL = "https://b.example.org/c.json" },
		"address":          func(c *Catalog) { c.Publisher = "autre" },
		"http":             func(c *Catalog) { c.Publisher, c.URL = "autre", "http://b.example.org/c.json" },
		"port":             func(c *Catalog) { c.Publisher, c.URL = "autre", "https://b.example.org:8443/c.json" },
		"user":             func(c *Catalog) { c.Publisher, c.URL = "autre", "https://u@b.example.org/c.json" },
		"key":              func(c *Catalog) { c.Publisher, c.URL, c.Key = "autre", "https://b.example.org/c.json", []byte{1} },
		"name":             func(c *Catalog) { c.Publisher, c.URL, c.Name = "autre", "https://b.example.org/c.json", "deux\nlignes" },
	} {
		c := valid()
		change(&c)
		if l.Add(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for i := len(l.List()) - 1; i < Max; i++ {
		c := valid()
		c.Publisher, c.URL = "editeur-"+string(rune('a'+i)), "https://"+string(rune('a'+i))+".example.org/c.json"
		if err := l.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	c := valid()
	c.Publisher, c.URL = "de-trop", "https://z.example.org/c.json"
	if err := l.Add(c); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
}

// A catalog whose key Osixia revoked is refused; one added before is no
// longer listed, and is forgotten when its publisher comes back with a new
// key.
func TestRevokedKey(t *testing.T) {
	preinstalled(t)
	old := valid()
	defer func(f func([]byte) bool) { revoked = f }(revoked)
	revoked = func(key []byte) bool { return bytes.Equal(key, old.Key) }
	l := (&space{t: t}).open()
	if err := l.Add(old); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked key added: %v", err)
	}
	revoked = func([]byte) bool { return false }
	if err := l.Add(old); err != nil {
		t.Fatal(err)
	}
	revoked = func(key []byte) bool { return bytes.Equal(key, old.Key) }
	if len(l.List()) != 0 {
		t.Fatal("revoked catalog still listed")
	}
	again := old
	again.Key = bytes.Repeat([]byte{7}, len(old.Key))
	if err := l.Add(again); err != nil {
		t.Fatalf("publisher back with a new key: %v", err)
	}
	if list := l.List(); len(list) != 1 || !bytes.Equal(list[0].Key, again.Key) {
		t.Fatalf("%+v", list)
	}
}

// A preinstalled catalog is trusted from the start; removed, it stays
// removed, in the file as on reopening, and comes back only when added
// again exactly; another key or address cannot speak for its publisher; its
// key revoked, it is not trusted.
func TestBuiltin(t *testing.T) {
	official := Catalog{URL: "https://atoll.example.net/catalog.json", Publisher: "officiel", Name: "Officiel", Key: bytes.Repeat([]byte{9}, 32)}
	preinstalled(t, official)
	kept := &space{t: t}
	l := kept.open()
	if list := l.List(); len(list) != 1 || !list[0].Builtin || list[0].Publisher != "officiel" {
		t.Fatalf("not preinstalled: %+v", list)
	}
	if err := l.Add(official); !errors.Is(err, ErrKnown) {
		t.Fatalf("added twice: %v", err)
	}
	if err := l.Remove(official.URL); err != nil || len(l.List()) != 0 {
		t.Fatalf("not removed: %v", err)
	}
	again := kept.open()
	if len(again.List()) != 0 {
		t.Fatalf("back at reopening: %+v", again.List())
	}
	impostor := official
	impostor.Key = bytes.Repeat([]byte{8}, 32)
	if err := again.Add(impostor); !errors.Is(err, ErrOfficial) {
		t.Fatalf("another key for its publisher: %v", err)
	}
	if err := again.Add(official); err != nil || len(again.List()) != 1 || !again.List()[0].Builtin {
		t.Fatalf("not back: %+v %v", again.List(), err)
	}
	defer func(f func([]byte) bool) { revoked = f }(revoked)
	revoked = func(key []byte) bool { return bytes.Equal(key, official.Key) }
	if len(again.List()) != 0 {
		t.Fatal("revoked preinstalled catalog trusted")
	}
}

// A bare Atoll, built without any catalog, trusts none until one is added,
// and keeps nothing removed.
func TestBare(t *testing.T) {
	preinstalled(t)
	l := (&space{t: t}).open()
	if len(l.List()) != 0 {
		t.Fatalf("trusted: %+v", l.List())
	}
	if err := l.Remove("https://islets.atoll.osixia.net/v1/catalog.json"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("removed: %v", err)
	}
	if err := l.Add(valid()); err != nil || len(l.List()) != 1 || l.List()[0].Builtin {
		t.Fatalf("added: %+v %v", l.List(), err)
	}
}

// The catalogs of this build hold: none left out.
func TestDistributionCatalogs(t *testing.T) {
	if len(builtins()) != len(distribution.Trusted()) {
		t.Fatal("a preinstalled catalog does not hold")
	}
}

// A preinstalled publisher without a catalog is trusted by its key, never
// removed by an empty address; the publishers of this build, with a key or
// not, and that of development are never taken by a catalog added.
func TestWithoutCatalog(t *testing.T) {
	dev := Catalog{Publisher: "osixia-dev", Name: "Osixia Development", Key: bytes.Repeat([]byte{7}, 32)}
	if err := dev.validate(true); err != nil {
		t.Fatal(err)
	}
	if dev.Validate() == nil {
		t.Fatal("an added catalog without an address accepted")
	}
	preinstalled(t, dev)
	l := (&space{t: t}).open()
	if err := l.Remove(""); !errors.Is(err, ErrUnknown) || len(l.List()) != 1 {
		t.Fatalf("removed by an empty address: %v", err)
	}
	for _, publisher := range append([]string{distribution.Development.Publisher}, func() (p []string) {
		for _, c := range distribution.Catalogs {
			p = append(p, c.Publisher)
		}
		return
	}()...) {
		c := valid()
		c.Publisher = publisher
		if err := l.Add(c); !errors.Is(err, ErrOfficial) {
			t.Errorf("%s added: %v", publisher, err)
		}
	}
}

// A file is read strictly: its version, known fields, valid catalogs, none
// twice, within the bounds; New leaves out one that takes a preinstalled
// publisher, the others kept.
func TestDecode(t *testing.T) {
	official := Catalog{URL: "https://atoll.example.net/catalog.json", Publisher: "officiel", Name: "Officiel", Key: bytes.Repeat([]byte{9}, 32)}
	preinstalled(t, official)
	raw, err := File{Catalogs: []Catalog{valid()}, Removed: []string{"officiel"}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f, err := Decode(raw)
	if err != nil || len(f.Catalogs) != 1 || f.Removed[0] != "officiel" {
		t.Fatalf("%+v %v", f, err)
	}
	if l, left := New(f, nil); len(left) != 0 || len(l.List()) != 1 || l.List()[0].Publisher != "exemple" {
		t.Fatalf("%+v %v", l.List(), left)
	}
	other := valid()
	other.URL = "https://b.example.org/c.json"
	taken := valid()
	taken.Publisher, taken.URL = "officiel", "https://c.example.org/c.json"
	for name, raw := range map[string]string{
		"version": `{"version":2}`,
		"unknown": `{"version":1,"other":true}`,
		"two":     `{"version":1}{"version":1}`,
		"removed": `{"version":1,"removed":["Pas un éditeur"]}`,
		"twice":   `{"version":1,"removed":["a","a"]}`,
	} {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if raw, _ := (File{Catalogs: []Catalog{valid(), other}}).Encode(); raw != nil {
		if _, err := Decode(raw); err == nil {
			t.Error("a publisher twice accepted")
		}
	}
	raw, _ = File{Catalogs: []Catalog{taken, valid()}}.Encode()
	f, err = Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if l, left := New(f, nil); len(left) != 1 || len(l.List()) != 2 {
		t.Fatalf("preinstalled publisher taken: %+v %v", l.List(), left)
	}
}

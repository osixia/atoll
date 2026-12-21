package builder

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// A published catalog is copied with its files, checked; a second copy
// downloads nothing whole again; another key is refused.
func TestMirror(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	body := []byte(strings.Repeat("îlot ", 1000))
	sum := sha256.Sum256(body)
	print := hex.EncodeToString(sum[:])
	c := catalog.Catalog{Format: catalog.Format, Publisher: "osixia", Name: "Osixia", Generated: time.Now().UTC().Truncate(time.Second),
		Items: []catalog.Item{{ID: "perso", Name: "Perso", Version: "1", System: "linux", Architecture: "amd64", Size: int64(len(body)), SHA256: print,
			Parts: []catalog.Part{{Size: int64(len(body)), SHA256: print, URLs: []string{"perso.atoll"}}}}}}
	raw, _ := json.Marshal(c)
	files := map[string][]byte{"/islets/catalog.json": raw, "/islets/catalog.sig": catalog.Sign(raw, private), "/islets/perso.atoll": body}
	var parts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".atoll") {
			parts.Add(1)
		}
		w.Write(b)
	}))
	defer server.Close()
	mirrorClient, onAtoll = server.Client, func(context.Context) bool { return false }
	defer func() {
		mirrorClient, onAtoll = client, func(ctx context.Context) bool { atoll, _, _ := Network(ctx); return atoll }
	}()

	dir := filepath.Join(t.TempDir(), "cle")
	s := &Store{Dir: t.TempDir()}
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	if _, err := s.Mirror(context.Background(), server.URL+"/islets/catalog.json", dir, keys, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "perso.atoll")); string(got) != string(body) {
		t.Fatal("not the file")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, catalog.File)); string(got) != string(raw) {
		t.Fatal("the catalog is not as signed")
	}
	if _, err := s.Mirror(context.Background(), server.URL+"/islets/catalog.json", dir, keys, nil, io.Discard); err != nil || parts.Load() != 1 {
		t.Fatalf("again: %v, %d downloads", err, parts.Load())
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := s.Mirror(context.Background(), server.URL+"/islets/catalog.json", t.TempDir(), []isletfile.Key{{Publisher: "osixia", Public: other}}, nil, io.Discard); err == nil {
		t.Fatal("another key accepted")
	}
	if _, err := s.Mirror(context.Background(), server.URL+"/islets/catalog.json", t.TempDir(), nil, public, io.Discard); err != nil {
		t.Fatalf("with the key given: %v", err)
	}
}

func TestMirrorSelection(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	files := map[string][]byte{}
	item := func(id string, parent *catalog.Item) catalog.Item {
		body := []byte(id)
		sum := sha256.Sum256(body)
		print := hex.EncodeToString(sum[:])
		files["/"+id+".atoll"] = body
		it := catalog.Item{ID: id, Name: id, Version: "1", System: "linux", Architecture: "amd64",
			Disk: print, Size: int64(len(body)), SHA256: print,
			Parts: []catalog.Part{{Size: int64(len(body)), SHA256: print, URLs: []string{id + ".atoll"}}}}
		if parent != nil {
			it.From = &isletfile.Parent{Name: parent.Name, SHA256: parent.Disk, Version: parent.Version, Capacity: 1}
		}
		return it
	}
	base := item("base", nil)
	common := item("commun", &base)
	c := catalog.Catalog{Format: catalog.Format, Publisher: "osixia", Name: "Osixia", Generated: time.Now().UTC().Truncate(time.Second),
		Items: []catalog.Item{item("internet", &common), item("bureau", &common), item("autre", nil), common, base}}
	c.Items[0].Tags = []string{"13"}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	files["/catalog.json"], files["/catalog.sig"] = raw, catalog.Sign(raw, private)
	var parts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".atoll") {
			parts.Add(1)
		}
		w.Write(files[r.URL.Path])
	}))
	defer server.Close()
	oldClient, oldAtoll := mirrorClient, onAtoll
	mirrorClient, onAtoll = server.Client, func(context.Context) bool { return false }
	defer func() { mirrorClient, onAtoll = oldClient, oldAtoll }()

	dir := filepath.Join(t.TempDir(), "cle")
	s := &Store{Dir: t.TempDir()}
	copyIDs := func(ids ...string) error {
		_, err := s.Mirror(t.Context(), server.URL+"/catalog.json", dir, nil, public, io.Discard, ids...)
		return err
	}
	if err := copyIDs("internet", "absent"); err == nil || parts.Load() != 0 {
		t.Fatal("unknown selection must fail before copying")
	}
	if err := copyIDs("internet", "internet:absent"); err == nil || parts.Load() != 0 {
		t.Fatal("unknown tag must fail before copying")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("destination touched before validation")
	}
	for range 2 {
		if err := copyIDs("bureau", "internet:13", "bureau", "internet:latest"); err != nil {
			t.Fatal(err)
		}
		if parts.Load() != 4 {
			t.Fatalf("got %d downloads", parts.Load())
		}
	}
	for _, name := range []string{"catalog.json", "catalog.sig", "internet.atoll", "bureau.atoll", "commun.atoll", "base.atoll"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != string(files["/"+name]) {
			t.Fatalf("changed or missing %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "autre.atoll")); !os.IsNotExist(err) {
		t.Fatal("unselected islet copied")
	}
	// The same signed catalog still resolves an omitted item online.
	if err := copyIDs("autre"); err != nil || parts.Load() != 5 {
		t.Fatal("cannot extend the partial copy", err, parts.Load())
	}
	if data, err := os.ReadFile(filepath.Join(dir, "autre.atoll")); err != nil || string(data) != "autre" {
		t.Fatal("missing extra islet", err)
	}
}

func TestMirrorChain(t *testing.T) {
	var c catalog.Catalog
	for i := 0; i <= isletfile.MaxChain+1; i++ {
		id := fmt.Sprintf("base-%d", i)
		it := catalog.Item{ID: id, Name: id, Version: "1", Architecture: "amd64", Disk: fmt.Sprintf("%064x", i)}
		if i > 0 {
			parent := c.Items[i-1]
			it.From = &isletfile.Parent{Name: parent.Name, SHA256: parent.Disk, Version: parent.Version, Capacity: 1}
		}
		c.Items = append(c.Items, it)
	}
	if got, err := mirrorItems(c, []string{c.Items[isletfile.MaxChain].ID}); err != nil || len(got) != isletfile.MaxChain+1 {
		t.Fatal(len(got), err)
	}
	if _, err := mirrorItems(c, []string{c.Items[1].ID, c.Items[isletfile.MaxChain+1].ID}); err == nil {
		t.Fatal("accepted a chain over the limit")
	}
	c.Items[0].Architecture = "arm64"
	if _, err := mirrorItems(c, []string{c.Items[1].ID}); err == nil {
		t.Fatal("accepted base from another architecture")
	}
	c.Items[0].Architecture = "amd64"
	c.Items[0].From = c.Items[2].From
	if _, err := mirrorItems(c, []string{c.Items[1].ID}); err == nil {
		t.Fatal("accepted a cycle")
	}
}

func TestMirrorVersionsAndTags(t *testing.T) {
	items := []catalog.Item{
		{ID: "internet", Architecture: "amd64", Version: "3", Tags: []string{"13"}},
		{ID: "bureau", Architecture: "amd64", Version: "1", Tags: []string{"13"}},
		{ID: "internet", Architecture: "arm64", Version: "2", Tags: []string{"stable"}},
		{ID: "internet", Architecture: "amd64", Version: "1", Tags: []string{"stable"}},
	}
	c := catalog.Catalog{Items: items}
	for _, tc := range []struct {
		selectors []string
		want      []catalog.Item
	}{
		{[]string{"internet", "internet"}, []catalog.Item{items[0], items[2], items[3]}},
		{[]string{"internet:13"}, []catalog.Item{items[0]}},
		{[]string{"internet:stable"}, items[2:]},
		{[]string{"internet:latest"}, items[2:]},
		{[]string{"internet:13", "internet:latest", "bureau"}, items},
	} {
		got, err := mirrorItems(c, tc.selectors)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v: got %v, %v, want %v", tc.selectors, got, err, tc.want)
		}
	}
	for _, bad := range []string{"internet:", ":13", "internet:13:stable", "internet:absent"} {
		if _, err := mirrorItems(c, []string{"internet", bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

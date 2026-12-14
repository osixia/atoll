package builder

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

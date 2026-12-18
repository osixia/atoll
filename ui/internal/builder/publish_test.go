package builder

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/osixia/atoll/contracts/catalog"
)

// The parts go first, then the catalog, under the version and the address
// that does not change, with the token of the job.
func TestUpload(t *testing.T) {
	var mu sync.Mutex
	var got []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.Header.Get("JOB-TOKEN") != "jeton" {
			http.Error(w, "refusé", http.StatusUnauthorized)
			return
		}
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		got = append(got, strings.TrimPrefix(r.URL.Path, "/api/v4/projects/7/packages/generic/islets/"))
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	dir := t.TempDir()
	for _, name := range []string{"debian-13.atoll", catalog.PublicFile, catalog.File, catalog.SignatureFile} {
		os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644)
	}
	lab := GitLab{Project: server.URL + "/api/v4/projects/7", Package: "islets", Version: "2026.11", Current: "current", JobToken: "jeton", client: server.Client()}
	mirror, err := lab.PublishMirror()
	if err != nil || !strings.HasSuffix(mirror, "/packages/generic/islets/2026.11/") {
		t.Fatalf("%q %v", mirror, err)
	}
	c := catalog.Catalog{Items: []catalog.Item{{Parts: []catalog.Part{{URLs: []string{mirror + "debian-13.atoll", "debian-13.atoll"}}}}}}
	if err := lab.Upload(context.Background(), dir, c, io.Discard); err != nil {
		t.Fatal(err)
	}
	want := "2026.11/debian-13.atoll 2026.11/catalog.pub 2026.11/catalog.json 2026.11/catalog.sig current/catalog.pub current/catalog.json current/catalog.sig"
	if strings.Join(got, " ") != want {
		t.Fatalf("%v", got)
	}
	lab.JobToken = "faux"
	if err := lab.Upload(context.Background(), dir, c, io.Discard); err == nil {
		t.Fatal("a refusal not reported")
	}
}


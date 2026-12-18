package builder

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// registry is a package registry of GitLab, in memory.
type registry struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (r *registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("JOB-TOKEN") != "jeton" {
		http.Error(w, "refusé", http.StatusUnauthorized)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch req.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(req.Body)
		r.files[req.URL.Path] = b
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet:
		b, ok := r.files[req.URL.Path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write(b)
	}
}

func recipe(t *testing.T, dir, id, body string) {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, id), 0o755)
	os.WriteFile(filepath.Join(dir, id, RecipeFile), []byte(body), 0o644)
	os.WriteFile(filepath.Join(dir, id, setupFile), []byte("#!/bin/bash\n"), 0o755)
}

const (
	baseRecipeBody = `{"id": "debian", "name": "Debian", "tags": ["13"], "system": "linux",
		"source": {"url": "https://cloud.debian.org/x.qcow2", "sha512": "` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"}}`
	persoRecipeBody = `{"id": "perso", "name": "Perso", "system": "linux", "from": "debian:13"}`
)

// releaser releases the recipes of a folder into to with a build that
// makes a new file each time, named after the print of its disk.
type releaser struct {
	t       *testing.T
	recipes string
	key     ed25519.PrivateKey
	to      Destination
	built   []string
	n       int
}

func newReleaser(t *testing.T, to Destination) *releaser {
	_, key, _ := ed25519.GenerateKey(nil)
	r := &releaser{t: t, recipes: t.TempDir(), key: key, to: to}
	recipe(t, r.recipes, "debian", baseRecipeBody)
	recipe(t, r.recipes, "perso", persoRecipeBody)
	return r
}

func (r *releaser) build(_ context.Context, dir string, o BuildOptions) (string, error) {
	rec, err := ReadRecipe(dir)
	if err != nil {
		return "", err
	}
	if rec.From != "" {
		if _, err := os.Stat(o.From); err != nil {
			r.t.Errorf("%s built without the islet it starts from", rec.ID)
		}
	}
	r.n++
	r.built = append(r.built, rec.ID)
	disk := []byte(fmt.Sprintf("disque %d de %s", r.n, rec.ID))
	sum := sha256.Sum256(disk)
	m := isletfile.Manifest{Format: isletfile.Format, Name: rec.Name, Version: DiskVersion(hex.EncodeToString(sum[:])), System: "linux", Architecture: "amd64",
		Created: time.Now().UTC().Truncate(time.Second), Wishes: isletfile.Wishes{MemoryMiB: 1024, CPUs: 1, Screens: 1}}
	out := filepath.Join(o.Out, rec.ID+isletfile.Extension)
	writeIslet(r.t, out, m, disk)
	return out, nil
}

func (r *releaser) release(rebuild []string, tag string) (catalog.Catalog, error) {
	r.built = nil
	return (&Store{Dir: r.t.TempDir()}).Release(context.Background(), ReleaseOptions{Recipes: r.recipes, Out: r.t.TempDir(), To: r.to, Key: r.key,
		Publisher: "osixia", Name: "Osixia", Rebuild: rebuild, Tag: tag, build: r.build})
}

func (r *releaser) expect(what string, c catalog.Catalog, err error, built string, items int) {
	r.t.Helper()
	if err != nil || strings.Join(r.built, " ") != built || len(c.Items) != items {
		r.t.Fatalf("%s: %v, built %q, %d item(s)", what, err, r.built, len(c.Items))
	}
}

func latest(c catalog.Catalog, id string) catalog.Item {
	return c.Items[c.Tagged("amd64", func(it catalog.Item) bool { return it.ID == id }, catalog.Latest)]
}

// What changed is built, the rest kept; an islet built again builds those
// that start from the tag it takes; asked, an unchanged recipe is built
// again.
func TestReleaseFolder(t *testing.T) {
	dir := t.TempDir()
	r := newReleaser(t, Folder(dir))

	c, err := r.release(nil, "")
	r.expect("first", c, err, "debian perso", 2)
	perso := latest(c, "perso")
	if perso.Recipe == "" || len(perso.Version) != 12 {
		t.Fatalf("%+v", perso)
	}
	if _, err := os.Stat(filepath.Join(dir, "perso-amd64-"+perso.Version+isletfile.Extension)); err != nil {
		t.Fatal("perso not in the folder under its version")
	}

	c, err = r.release(nil, "")
	r.expect("nothing changed", c, err, "", 2)

	// The islet alone, over Debian 13 taken from the registry.
	os.WriteFile(filepath.Join(r.recipes, "perso", setupFile), []byte("#!/bin/bash\napt-get install loupe\n"), 0o755)
	c, err = r.release(nil, "")
	r.expect("perso changed", c, err, "perso", 3)

	// What they share: every islet, those over them.
	os.MkdirAll(filepath.Join(r.recipes, commonDir), 0o755)
	os.WriteFile(filepath.Join(r.recipes, commonDir, "boot.sh"), []byte("true\n"), 0o644)
	c, err = r.release(nil, "")
	r.expect("common changed", c, err, "debian perso", 5)

	c, err = r.release([]string{"perso"}, "")
	r.expect("perso again", c, err, "perso", 6)
	c, err = r.release([]string{RebuildAll}, "")
	r.expect("all again", c, err, "debian perso", 8)
	if i := c.Tagged("amd64", func(it catalog.Item) bool { return it.ID == "debian" }, "13"); i < 0 || c.Items[i].Version != latest(c, "debian").Version {
		t.Fatal("the tag of the recipe not on its last version")
	}
	// Debian 14 published: perso, on debian:13, stays.
	recipe(t, r.recipes, "debian", strings.Replace(baseRecipeBody, `["13"]`, `["14"]`, 1))
	c, err = r.release(nil, "")
	r.expect("debian 14", c, err, "debian", 9)
	// A loop of from refused.
	recipe(t, r.recipes, "debian", `{"id": "debian", "name": "Debian", "system": "linux", "from": "perso"}`)
	if _, err := r.release(nil, ""); err == nil || len(r.built) != 0 {
		t.Fatal("a loop of from built")
	}
	recipe(t, r.recipes, "debian", baseRecipeBody)
	if _, err := r.release([]string{"inconnu"}, ""); err == nil {
		t.Fatal("an unknown recipe built again")
	}

	// Another key: the catalog there is not read, nothing kept.
	_, r.key, _ = ed25519.GenerateKey(nil)
	if _, err := r.release([]string{"perso"}, ""); err == nil || len(r.built) != 0 {
		t.Fatal("published over a catalog signed by another key")
	}
}

// A tag names one version of an islet, put by a release or moved after.
func TestReleaseTag(t *testing.T) {
	dir := t.TempDir()
	r := newReleaser(t, Folder(dir))
	c, err := r.release(nil, "stable")
	r.expect("first", c, err, "debian perso", 2)
	first := latest(c, "perso")
	c, err = r.release([]string{"perso"}, "")
	r.expect("second", c, err, "perso", 3)
	perso := func(it catalog.Item) bool { return it.ID == "perso" }
	if i := c.Tagged("amd64", perso, "stable"); i < 0 || c.Items[i].Version != first.Version {
		t.Fatalf("stable moved by a release without tag: %d", i)
	}
	c, err = r.release([]string{"perso"}, "stable")
	r.expect("third", c, err, "perso", 4)
	if i := c.Tagged("amd64", perso, "stable"); i != len(c.Items)-1 {
		t.Fatalf("stable not on the last: %d", i)
	}

	// Back to the first, nothing built.
	c, err = Tag(context.Background(), TagOptions{To: Folder(dir), Out: t.TempDir(), Key: r.key, Publisher: "osixia", ID: "perso", Version: first.Version, Tag: "stable"})
	if err != nil || c.Items[c.Tagged("amd64", perso, "stable")].Version != first.Version {
		t.Fatalf("tag: %v", err)
	}
	read, err := Folder(dir).Published(context.Background(), []isletfile.Key{{Publisher: "osixia", Public: r.key.Public().(ed25519.PublicKey)}})
	if err != nil || read.Items[read.Tagged("amd64", perso, "stable")].Version != first.Version {
		t.Fatalf("tag not kept: %v", err)
	}
	c, err = Tag(context.Background(), TagOptions{To: Folder(dir), Out: t.TempDir(), Key: r.key, Publisher: "osixia", ID: "perso", Version: first.Version, Tag: "stable", Remove: true})
	if err != nil || c.Tagged("amd64", perso, "stable") >= 0 {
		t.Fatalf("untag: %v", err)
	}
	for _, tag := range []string{"latest", "Stable", ""} {
		if _, err := r.release(nil, tag); tag != "" && err == nil {
			t.Fatalf("%q accepted", tag)
		}
	}
	if _, err := Tag(context.Background(), TagOptions{To: Folder(dir), Out: t.TempDir(), Key: r.key, Publisher: "osixia", ID: "perso", Version: "000000000000", Tag: "stable"}); err == nil {
		t.Fatal("a version not published tagged")
	}
}

// In GitLab, each version under its own package, the catalog under
// catalog/current; the base of an islet built again comes from there.
func TestReleaseGitLab(t *testing.T) {
	reg := &registry{files: map[string][]byte{}}
	server := httptest.NewTLSServer(reg)
	defer server.Close()
	lab := GitLab{Project: server.URL + "/api/v4/projects/7", JobToken: "jeton", client: server.Client()}
	r := newReleaser(t, lab)
	c, err := r.release(nil, "")
	r.expect("first", c, err, "debian perso", 2)
	v := latest(c, "perso").Version
	if _, ok := reg.files["/api/v4/projects/7/packages/generic/perso/"+v+"/perso-amd64-"+v+".atoll"]; !ok {
		t.Fatal("perso not under its package")
	}
	if _, ok := reg.files["/api/v4/projects/7/packages/generic/catalog/current/catalog.json"]; !ok {
		t.Fatal("catalog not published")
	}
	c, err = r.release(nil, "")
	r.expect("nothing changed", c, err, "", 2)
	c, err = r.release([]string{"perso"}, "")
	r.expect("perso again", c, err, "perso", 3)
	if names := slices.Collect(func(yield func(string) bool) {
		for path := range reg.files {
			if strings.Contains(path, "/catalog/") && !yield(path) {
				return
			}
		}
	}); len(names) != 3 {
		t.Fatalf("catalog files: %v", names)
	}

	lab.JobToken = ""
	if _, err := newReleaser(t, lab).release(nil, ""); err == nil {
		t.Fatal("published without a token")
	}
}

// The print of a recipe follows its files and those it shares, never a link.
func TestRecipePrint(t *testing.T) {
	project := t.TempDir()
	recipe(t, project, "perso", persoRecipeBody)
	dir := filepath.Join(project, "perso")
	first, err := RecipePrint(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := RecipePrint(dir + "/"); again != first {
		t.Fatal("the same recipe, another print")
	}
	os.MkdirAll(filepath.Join(project, commonDir), 0o755)
	os.WriteFile(filepath.Join(project, commonDir, "a"), []byte("a"), 0o644)
	withCommon, _ := RecipePrint(dir)
	os.MkdirAll(filepath.Join(dir, filesDir), 0o755)
	os.WriteFile(filepath.Join(dir, filesDir, "a"), []byte("a"), 0o644)
	withFiles, _ := RecipePrint(dir)
	if withCommon == first || withFiles == withCommon {
		t.Fatal("a file not in the print")
	}
	os.Symlink("/etc/shadow", filepath.Join(project, commonDir, "shadow"))
	if _, err := RecipePrint(dir); err == nil {
		t.Fatal("a link read")
	}
}

func TestMoveTagKeepsOtherArchitecture(t *testing.T) {
	items := []catalog.Item{
		{ID: "debian", Architecture: "amd64", Version: "1", Tags: []string{"stable"}},
		{ID: "debian", Architecture: "arm64", Version: "1", Tags: []string{"stable"}},
		{ID: "debian", Architecture: "amd64", Version: "2"},
	}
	moveTag(items, 2, "stable")
	if len(items[0].Tags) != 0 || len(items[1].Tags) != 1 || len(items[2].Tags) != 1 {
		t.Fatalf("%+v", items)
	}
}

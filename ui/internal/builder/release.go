package builder

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// A release builds the recipes of a folder into a registry of islets
// (ARCHITECTURE.md 12.9), as an image of Docker is built and pushed: the
// signed catalog, each version of each islet beside it. The registry is
// kept in a folder (a USB key, what a web server serves) or in the package
// registry of a GitLab project; the catalog is the same. A recipe is built
// again when its print changes (RecipePrint), or when asked; a base built
// again builds the islets over it. Each version is named after the print of
// its disk, never replaced nor removed; a tag names one, the last of each
// islet being its latest.

// Destination is where a registry is kept.
type Destination interface {
	// Published reads the catalog there, signed by one of keys, an empty
	// one before the first release; unreadable or signed by another key,
	// nothing may be published over it.
	Published(ctx context.Context, keys []isletfile.Key) (catalog.Catalog, error)
	// Mirror is the address of the files of id at version for the catalog
	// to name them first, empty for files beside the catalog alone.
	Mirror(id, version string) (string, error)
	// Put keeps the parts of it, from dir, before the catalog names them.
	Put(ctx context.Context, dir string, it catalog.Item, log io.Writer) error
	// Fetch gives the file of it, published there, in path, checked.
	Fetch(ctx context.Context, it catalog.Item, path string) error
	// PutCatalog keeps the catalog and its signature of dir, last.
	PutCatalog(ctx context.Context, dir string, log io.Writer) error
}

// ReleaseOptions are the choices of a release: the folder of the recipes,
// one folder each, common/ beside them; Out, where the files are made; To,
// the registry; the key and publisher that sign, the name of the catalog
// (that of the catalog there when empty); Rebuild, recipes built again
// though unchanged ("all" for every one); Tag, put on what is built.
type ReleaseOptions struct {
	Recipes   string
	Out       string
	To        Destination
	Key       ed25519.PrivateKey
	Publisher string
	Name      string
	Rebuild   []string
	Tag       string
	Log       io.Writer
	// build replaces the build of an islet in tests.
	build func(ctx context.Context, dir string, o BuildOptions) (string, error)
}

// RebuildAll asks every recipe built again.
const RebuildAll = "all"

// Release builds what changed and keeps it with the catalog, which it
// returns. Without the catalog there readable and signed by the key,
// nothing is kept: a catalog never loses an islet.
func (s *Store) Release(ctx context.Context, o ReleaseOptions) (catalog.Catalog, error) {
	if o.Log == nil {
		o.Log = io.Discard
	}
	logf := func(format string, args ...any) { fmt.Fprintf(o.Log, "osixia-atoll-islet: "+format+"\n", args...) }
	if o.Key == nil || o.Publisher == "" || o.To == nil {
		return catalog.Catalog{}, errors.New("Une publication se signe : donnez la clé, l’éditeur et la destination.")
	}
	if o.Tag != "" && !validTag(o.Tag) {
		return catalog.Catalog{}, errTag
	}
	recipes, err := readRecipes(o.Recipes)
	if err != nil {
		return catalog.Catalog{}, err
	}
	prints := map[string]string{}
	for id := range recipes {
		if prints[id], err = RecipePrint(filepath.Join(o.Recipes, id)); err != nil {
			return catalog.Catalog{}, fmt.Errorf("%s : %w", id, err)
		}
	}
	current, err := o.To.Published(ctx, []isletfile.Key{{Publisher: o.Publisher, Public: o.Key.Public().(ed25519.PublicKey)}})
	if err != nil {
		return catalog.Catalog{}, err
	}
	logf("catalogue : %d fichier(s)", len(current.Items))
	if o.Name == "" {
		o.Name = current.Name
	}
	if o.Name == "" {
		return catalog.Catalog{}, errors.New("Un premier catalogue a un nom : donnez-le (-name).")
	}
	plan, err := planRelease(recipes, prints, current, o.Rebuild)
	if err != nil {
		return catalog.Catalog{}, err
	}
	if len(plan) == 0 {
		logf("rien de nouveau : chaque recette est publiée telle qu’elle est")
		return current, nil
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return catalog.Catalog{}, err
	}
	build := o.build
	if build == nil {
		build = s.Build
	}
	next := current
	next.Format, next.Publisher, next.Name, next.Generated = catalog.Format, o.Publisher, o.Name, time.Now().UTC().Truncate(time.Second)
	next.Items = slices.Clone(current.Items)
	for _, r := range plan {
		from := ""
		if r.From != "" {
			// The version its tag names, published or just built, fetched
			// beside what it makes with those under it.
			if from, err = fetchFrom(ctx, o, next, r, logf); err != nil {
				return catalog.Catalog{}, err
			}
		}
		logf("construction de %s", r.ID)
		built, err := build(ctx, filepath.Join(o.Recipes, r.ID), BuildOptions{Out: o.Out, From: from, Key: o.Key, Publisher: o.Publisher, Log: o.Log})
		if err != nil {
			return catalog.Catalog{}, fmt.Errorf("%s : %w", r.ID, err)
		}
		version, err := fileVersion(built)
		if err != nil {
			return catalog.Catalog{}, fmt.Errorf("%s : %w", r.ID, err)
		}
		if slices.ContainsFunc(next.Items, func(it catalog.Item) bool {
			return it.ID == r.ID && it.Architecture == "amd64" && it.Version == version
		}) {
			return catalog.Catalog{}, fmt.Errorf("%s : la version %s est déjà publiée.", r.ID, version)
		}
		// Its own name, with its version: two versions side by side on a key.
		named := filepath.Join(o.Out, r.ID+"-amd64-"+version+isletfile.Extension)
		if err := copyFile(built, named); err != nil {
			return catalog.Catalog{}, err
		}
		mirror, err := o.To.Mirror(r.ID, version)
		if err != nil {
			return catalog.Catalog{}, err
		}
		var mirrors []string
		if mirror != "" {
			mirrors = []string{mirror}
		}
		item, err := catalogItem(named, r.ID, mirrors)
		if err != nil {
			return catalog.Catalog{}, err
		}
		item.Recipe = prints[r.ID]
		item.Storage = r.Storage
		if err := o.To.Put(ctx, o.Out, item, o.Log); err != nil {
			return catalog.Catalog{}, err
		}
		next.Items = append(next.Items, item)
		for _, tag := range r.Tags {
			moveTag(next.Items, len(next.Items)-1, tag)
		}
		if o.Tag != "" {
			moveTag(next.Items, len(next.Items)-1, o.Tag)
		}
		logf("%s %s publié", r.ID, version)
	}
	return next, writeCatalog(ctx, o.To, o.Out, next, o.Key, o.Log)
}

// TagOptions put Tag on the version Version of the islet ID kept in To,
// signed by Key for Publisher; Remove takes it off instead.
type TagOptions struct {
	Architecture string
	To           Destination
	Out          string
	Key          ed25519.PrivateKey
	Publisher    string
	ID           string
	Version      string
	Tag          string
	Remove       bool
	Log          io.Writer
}

// Tag puts a tag on a version published, or moves it there, without
// building anything: the files stay, the catalog is signed again.
func Tag(ctx context.Context, o TagOptions) (catalog.Catalog, error) {
	if o.Log == nil {
		o.Log = io.Discard
	}
	if o.Key == nil || o.Publisher == "" || o.To == nil {
		return catalog.Catalog{}, errors.New("Un catalogue se signe : donnez la clé, l’éditeur et la destination.")
	}
	if o.Architecture == "" {
		o.Architecture = "amd64"
	}
	if !catalog.ValidArchitecture(o.Architecture) {
		return catalog.Catalog{}, errors.New("architecture : amd64 ou arm64")
	}
	if !validTag(o.Tag) {
		return catalog.Catalog{}, errTag
	}
	c, err := o.To.Published(ctx, []isletfile.Key{{Publisher: o.Publisher, Public: o.Key.Public().(ed25519.PublicKey)}})
	if err != nil {
		return catalog.Catalog{}, err
	}
	i := slices.IndexFunc(c.Items, func(it catalog.Item) bool {
		return it.ID == o.ID && it.Architecture == o.Architecture && it.Version == o.Version
	})
	if i < 0 {
		return catalog.Catalog{}, fmt.Errorf("%s %s n’est pas dans le catalogue.", o.ID, o.Version)
	}
	c.Items = slices.Clone(c.Items)
	if o.Remove {
		c.Items[i].Tags = slices.DeleteFunc(slices.Clone(c.Items[i].Tags), func(t string) bool { return t == o.Tag })
	} else {
		moveTag(c.Items, i, o.Tag)
	}
	c.Generated = time.Now().UTC().Truncate(time.Second)
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return catalog.Catalog{}, err
	}
	return c, writeCatalog(ctx, o.To, o.Out, c, o.Key, o.Log)
}

var errTag = errors.New("Un tag : des minuscules, des chiffres, des points et des tirets, autre que latest.")

func validTag(tag string) bool { return catalog.TagPattern.MatchString(tag) && tag != catalog.Latest }

// moveTag puts tag on items[i] alone among the versions of its islet.
func moveTag(items []catalog.Item, i int, tag string) {
	for j := range items {
		if items[j].ID == items[i].ID && items[j].Architecture == items[i].Architecture && slices.Contains(items[j].Tags, tag) {
			items[j].Tags = slices.DeleteFunc(slices.Clone(items[j].Tags), func(t string) bool { return t == tag })
		}
	}
	items[i].Tags = append(slices.Clone(items[i].Tags), tag)
}

// writeCatalog signs c into dir, then keeps it in to.
func writeCatalog(ctx context.Context, to Destination, dir string, c catalog.Catalog, key ed25519.PrivateKey, log io.Writer) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("Ce catalogue n’a pas pu être décrit : %w", err)
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, catalog.File), raw, 0o644); err != nil {
		return err
	}
	if err := writePublicKey(dir, key.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, catalog.SignatureFile), catalog.Sign(raw, key), 0o644); err != nil {
		return err
	}
	return to.PutCatalog(ctx, dir, log)
}

// fetchFrom gives the build of r the file of the islet it starts from, the
// version its tag names in c, and those under it, beside what it makes
// under their names and versions.
func fetchFrom(ctx context.Context, o ReleaseOptions, c catalog.Catalog, r Recipe, logf func(string, ...any)) (string, error) {
	i := c.Tagged("amd64", func(it catalog.Item) bool { return it.ID == r.fromID() }, r.fromTag())
	if i < 0 {
		return "", fmt.Errorf("%s : %s n’est pas dans le catalogue.", r.ID, r.From)
	}
	first := ""
	for n := 0; ; n++ {
		it := c.Items[i]
		path := filepath.Join(o.Out, it.ID+"-"+it.Architecture+"-"+it.Version+isletfile.Extension)
		if v, err := fileVersion(path); err != nil || v != it.Version {
			logf("%s %s, publié : récupération", it.ID, it.Version)
			if err := o.To.Fetch(ctx, it, path); err != nil {
				return "", err
			}
		}
		if first == "" {
			first = path
		}
		if it.From == nil {
			return first, nil
		}
		if n == isletfile.MaxChain {
			return "", fmt.Errorf("%s : trop d’îlots sous %s.", r.ID, r.From)
		}
		under := it.From.SHA256
		if i = slices.IndexFunc(c.Items, func(it catalog.Item) bool { return it.Architecture == "amd64" && it.Disk == under }); i < 0 {
			return "", fmt.Errorf("%s : un îlot sous %s n’est pas dans le catalogue.", r.ID, r.From)
		}
	}
}

// fileVersion reads the version a file of an islet gives.
func fileVersion(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	file, err := isletfile.Open(f, nil)
	if err != nil {
		return "", fmt.Errorf("fichier refusé : %w", err)
	}
	return file.Manifest.Version, nil
}

// readRecipes reads the recipes of dir, one folder each, under the name of
// their identifier; a folder without islet.json, as common/, is none.
func readRecipes(dir string) (map[string]Recipe, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	recipes := map[string]Recipe{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, e.Name(), RecipeFile)); err != nil {
			continue
		}
		r, err := ReadRecipe(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("%s : %w", e.Name(), err)
		}
		if r.ID != e.Name() {
			return nil, fmt.Errorf("%s : l’identifiant de la recette est %s, son dossier doit porter ce nom.", e.Name(), r.ID)
		}
		recipes[r.ID] = r
	}
	if len(recipes) == 0 {
		return nil, errors.New("Aucune recette dans ce dossier.")
	}
	return recipes, nil
}

// planRelease gives the recipes to build, each after the one it starts
// from: those never published, those whose print changed, those asked
// again, and those whose tag names an islet built again (ARCHITECTURE.md
// 12.9).
func planRelease(recipes map[string]Recipe, prints map[string]string, current catalog.Catalog, rebuild []string) ([]Recipe, error) {
	all := slices.Contains(rebuild, RebuildAll)
	for _, id := range rebuild {
		if _, ok := recipes[id]; !ok && id != RebuildAll {
			return nil, fmt.Errorf("%s : aucune recette de ce nom à reconstruire.", id)
		}
	}
	changed := func(id string) bool {
		i := current.Tagged("amd64", func(it catalog.Item) bool { return it.ID == id }, catalog.Latest)
		return all || slices.Contains(rebuild, id) || i < 0 || current.Items[i].Recipe != prints[id]
	}
	ids := make([]string, 0, len(recipes))
	for id := range recipes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	// depth is the number of recipes of the folder under a recipe, which
	// orders them and refuses a loop.
	depth := map[string]int{}
	var depthOf func(id string, seen int) (int, error)
	depthOf = func(id string, seen int) (int, error) {
		if d, ok := depth[id]; ok {
			return d, nil
		}
		if seen > len(recipes) || seen > isletfile.MaxChain {
			return 0, fmt.Errorf("%s : ses from tournent en rond, ou sont trop nombreux.", id)
		}
		r := recipes[id]
		d := 0
		if r.From != "" {
			if _, here := recipes[r.fromID()]; here {
				under, err := depthOf(r.fromID(), seen+1)
				if err != nil {
					return 0, err
				}
				d = under + 1
			}
		}
		depth[id] = d
		return d, nil
	}
	for _, id := range ids {
		if _, err := depthOf(id, 0); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(ids, func(a, b string) int { return depth[a] - depth[b] })
	rebuilt := map[string]bool{}
	var plan []Recipe
	for _, id := range ids {
		r := recipes[id]
		over := false
		if r.From != "" && rebuilt[r.fromID()] {
			// Built again: its tag names the new version when the recipe
			// puts it, or for its latest.
			parent := recipes[r.fromID()]
			over = r.fromTag() == catalog.Latest || slices.Contains(parent.Tags, r.fromTag())
		}
		if changed(id) || over {
			plan = append(plan, r)
			rebuilt[id] = true
		}
	}
	return plan, nil
}

func copyFile(from, to string) error {
	if from == to {
		return nil
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// fetchParts writes the parts of it to path, each written by write, at
// most its size: each checked, then the whole, by a rename.
func fetchParts(it catalog.Item, path string, write func(p catalog.Part, w io.Writer) error) error {
	out, err := os.Create(path + ".part")
	if err != nil {
		return err
	}
	defer os.Remove(path + ".part")
	sum := sha256.New()
	for _, p := range it.Parts {
		part := sha256.New()
		count := &countWriter{}
		err := write(p, io.MultiWriter(out, sum, part, count))
		n := count.n
		if err != nil {
			out.Close()
			return fmt.Errorf("%s : %w", it.ID, err)
		}
		if n != p.Size || hex.EncodeToString(part.Sum(nil)) != p.SHA256 {
			out.Close()
			return fmt.Errorf("%s : un morceau ne correspond pas au catalogue", it.ID)
		}
	}
	if err := out.Close(); err != nil {
		return err
	}
	if hex.EncodeToString(sum.Sum(nil)) != it.SHA256 {
		return fmt.Errorf("%s : le fichier ne correspond pas au catalogue", it.ID)
	}
	return os.Rename(path+".part", path)
}

// Folder is a registry kept in a folder: the catalog and its signature,
// each part beside them under the name the catalog gives, as Atoll reads
// it on a USB key or a web server serves it.
type Folder string

func (d Folder) Published(_ context.Context, keys []isletfile.Key) (catalog.Catalog, error) {
	raw, err := os.ReadFile(filepath.Join(string(d), catalog.File))
	if errors.Is(err, os.ErrNotExist) {
		return catalog.Catalog{Format: catalog.Format, Items: []catalog.Item{}}, nil
	}
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("Le catalogue n’a pas pu être lu, rien n’est publié : %w", err)
	}
	sig, err := os.ReadFile(filepath.Join(string(d), catalog.SignatureFile))
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("La signature du catalogue n’a pas pu être lue, rien n’est publié : %w", err)
	}
	c, err := catalog.Parse(raw, sig, keys)
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("Le catalogue de %s est illisible, d’un ancien format ou signé par une autre clé, rien n’est publié ; pour repartir d’un catalogue neuf, videz ce dossier : %w", string(d), err)
	}
	return c, nil
}

func (Folder) Mirror(string, string) (string, error) { return "", nil }

func (d Folder) Put(_ context.Context, dir string, it catalog.Item, log io.Writer) error {
	if err := os.MkdirAll(string(d), 0o755); err != nil {
		return err
	}
	for _, p := range it.Parts {
		name, ok := besideName(p)
		if !ok {
			return fmt.Errorf("%s : un morceau sans nom", it.ID)
		}
		if same, _ := sameDir(dir, string(d)); same {
			continue
		}
		fmt.Fprintf(log, "osixia-atoll-islet: copie de %s\n", name)
		if err := copyFile(filepath.Join(dir, name), filepath.Join(string(d), name)); err != nil {
			return err
		}
	}
	return nil
}

func (d Folder) Fetch(_ context.Context, it catalog.Item, path string) error {
	return fetchParts(it, path, func(p catalog.Part, w io.Writer) error {
		name, ok := besideName(p)
		if !ok {
			return errors.New("un morceau sans nom")
		}
		f, err := os.Open(filepath.Join(string(d), name))
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, io.LimitReader(f, p.Size+1))
		return err
	})
}

// countWriter counts what is written.
type countWriter struct{ n int64 }

func (c *countWriter) Write(b []byte) (int, error) { c.n += int64(len(b)); return len(b), nil }

// PutCatalog writes the public key and signature before the catalog.
func (d Folder) PutCatalog(_ context.Context, dir string, _ io.Writer) error {
	if same, _ := sameDir(dir, string(d)); same {
		return nil
	}
	for _, name := range []string{catalog.PublicFile, catalog.SignatureFile, catalog.File} {
		tmp := filepath.Join(string(d), "."+name+".part")
		if err := copyFile(filepath.Join(dir, name), tmp); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(string(d), name)); err != nil {
			return err
		}
	}
	return nil
}

func sameDir(a, b string) (bool, error) {
	x, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	y, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(x, y), nil
}

// The registry of a GitLab project: each version of each islet under its
// own package (ID, version VERSION), the catalog under catalog/current.
const (
	catalogPackage = "catalog"
	currentVersion = "current"
)

func (g GitLab) check() error {
	u, err := url.Parse(g.Project)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || !strings.Contains(u.Path, "/api/v4/projects/"):
		return errors.New("Donnez l’adresse d’API du projet : https://…/api/v4/projects/ID.")
	case g.JobToken == "" && g.Token == "":
		return errors.New("Il faut un jeton : celui du job (CI_JOB_TOKEN) ou le vôtre (GITLAB_TOKEN).")
	}
	return nil
}

func (g GitLab) at(pkg, version string) GitLab {
	g.Package, g.Version = pkg, version
	return g
}

func (g GitLab) Published(ctx context.Context, keys []isletfile.Key) (catalog.Catalog, error) {
	if err := g.check(); err != nil {
		return catalog.Catalog{}, err
	}
	return g.published(ctx, keys)
}

func (g GitLab) Mirror(id, version string) (string, error) {
	if !packageName.MatchString(id) || !packageName.MatchString(version) {
		return "", errors.New("Le paquet et les versions : des lettres, des chiffres, des points et des tirets.")
	}
	return g.folder(id, version), nil
}

func (g GitLab) Put(ctx context.Context, dir string, it catalog.Item, log io.Writer) error {
	return g.at(it.ID, it.Version).uploadParts(ctx, dir, it, log)
}

func (g GitLab) Fetch(ctx context.Context, it catalog.Item, path string) error {
	return fetchParts(it, path, func(p catalog.Part, w io.Writer) error {
		_, found, err := g.download(ctx, p.URLs[0], w, p.Size)
		if err == nil && !found {
			err = errors.New("absent")
		}
		return err
	})
}

func (g GitLab) PutCatalog(ctx context.Context, dir string, log io.Writer) error {
	for _, name := range []string{catalog.PublicFile, catalog.File, catalog.SignatureFile} {
		fmt.Fprintf(log, "osixia-atoll-islet: envoi de %s\n", name)
		if err := g.put(ctx, g.httpClient(), g.folder(catalogPackage, currentVersion)+name, filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func (g GitLab) httpClient() *http.Client {
	if g.client != nil {
		return g.client
	}
	return &http.Client{Timeout: 6 * time.Hour}
}

func (g GitLab) authorize(r *http.Request) {
	if g.JobToken != "" {
		r.Header.Set("JOB-TOKEN", g.JobToken)
	} else {
		r.Header.Set("PRIVATE-TOKEN", g.Token)
	}
}

// get reads address, bounded; found is false for a file not published.
func (g GitLab) get(ctx context.Context, address string, max int64) ([]byte, bool, error) {
	var b bytes.Buffer
	_, found, err := g.download(ctx, address, &b, max)
	return b.Bytes(), found, err
}

// download writes address to w, at most max bytes; found is false for a
// file not published.
func (g GitLab) download(ctx context.Context, address string, w io.Writer, max int64) (int64, bool, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, false, err
	}
	g.authorize(request)
	response, err := g.httpClient().Do(request)
	if err != nil {
		return 0, false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return 0, false, nil
	}
	if response.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("GitLab a répondu %d", response.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(response.Body, max+1))
	if err == nil && n > max {
		err = errors.New("trop grand")
	}
	return n, err == nil, err
}

// published reads the current catalog: none before the first release.
func (g GitLab) published(ctx context.Context, keys []isletfile.Key) (catalog.Catalog, error) {
	folder := g.folder(catalogPackage, currentVersion)
	raw, found, err := g.get(ctx, folder+catalog.File, catalog.MaxSize)
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("Le catalogue publié n’a pas pu être lu, rien n’est publié : %w", err)
	}
	if !found {
		return catalog.Catalog{Format: catalog.Format, Items: []catalog.Item{}}, nil
	}
	sig, found, err := g.get(ctx, folder+catalog.SignatureFile, 128)
	if err != nil || !found {
		return catalog.Catalog{}, fmt.Errorf("La signature du catalogue publié n’a pas pu être lue, rien n’est publié : %w", errors.Join(err, errors.New("absente")))
	}
	c, err := catalog.Parse(raw, sig, keys)
	if err != nil {
		return catalog.Catalog{}, fmt.Errorf("Le catalogue publié n’est pas signé par cette clé, rien n’est publié : %w", err)
	}
	return c, nil
}

// uploadParts sends the parts of item, from dir, under the package of g.
func (g GitLab) uploadParts(ctx context.Context, dir string, it catalog.Item, log io.Writer) error {
	for _, p := range it.Parts {
		name, ok := besideName(p)
		if !ok {
			return fmt.Errorf("%s : un morceau sans nom", it.ID)
		}
		fmt.Fprintf(log, "osixia-atoll-islet: envoi de %s\n", name)
		if err := g.put(ctx, g.httpClient(), g.folder(g.Package, g.Version)+url.PathEscape(name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

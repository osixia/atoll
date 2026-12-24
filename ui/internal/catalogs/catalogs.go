// Package catalogs reads the catalogs of islets (ARCHITECTURE.md 12.9) and
// gives the files they list: those trusted, on their servers, or one in a
// folder of this computer, as on a USB key. A catalog comes from outside:
// read strictly, signed by a key Atoll trusts; a file it lists is downloaded by
// osixia-atoll-fetch, confined, and stays untrusted until its import, which also
// checks that it is what the catalog announced.
package catalogs

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"io"
	"log"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletarch"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/fetch"
)

// Preinstalled is a catalog trusted from the start with this build of
// Atoll (contracts/distribution, ARCHITECTURE.md 12.9).
type Preinstalled struct {
	Name, Publisher, URL string
	Key                  ed25519.PublicKey
}

// PreinstalledCatalogs are those of this build, none for a bare Atoll; those
// whose key does not hold, or is revoked, left out. osixia-atoll-agent keeps which
// ones the person removed: these serve without it.
func PreinstalledCatalogs() []Preinstalled {
	var out []Preinstalled
	for _, d := range distribution.Trusted() {
		key, err := hex.DecodeString(d.Key)
		if err != nil || len(key) != ed25519.PublicKeySize || isletfile.Revoked(key, nil) {
			continue
		}
		out = append(out, Preinstalled{Name: d.Name, Publisher: d.Publisher, URL: d.URL, Key: key})
	}
	return out
}

// PreinstalledKeys are the keys of the catalogs of this build.
func PreinstalledKeys() []isletfile.Key {
	var keys []isletfile.Key
	for _, p := range PreinstalledCatalogs() {
		keys = append(keys, isletfile.Key{Publisher: p.Publisher, Public: p.Key})
	}
	return keys
}

// The messages say what the person can do about it; the details go to the log.
var (
	ErrPublication = errors.New("Impossible de vérifier le serveur des îlots Osixia. Vérifiez les mises à jour de cet ordinateur.")
	ErrIdentity    = errors.New("L’identité du serveur ou de l’éditeur ne correspond plus. Vérifiez ce changement avant de retirer puis de rajouter le catalogue.")
	ErrUnreachable = errors.New("Les îlots proposés n’ont pas pu être lus. Vérifiez la connexion à Internet, puis réessayez.")
	ErrRefused     = errors.New("La liste des îlots proposés ne peut pas être lue : elle n’a pas la signature attendue.")
	ErrDownload    = errors.New("Cet îlot n’a pas pu être téléchargé. Vérifiez la connexion à Internet, puis réessayez : le téléchargement reprendra où il s’est arrêté.")
	ErrFile        = errors.New("Ce fichier ne correspond pas à ce que la liste annonce.")
	ErrAddress     = errors.New("Donnez l’adresse du catalogue, par exemple islets.exemple.fr : elle doit être en https.")
	ErrKey         = errors.New("Cette clé n’est pas lisible : copiez les 64 caractères donnés par l’éditeur du catalogue.")
	ErrToken       = errors.New("Ce jeton d’accès n’est pas lisible : une ligne, sans espace.")
)

// Source is where a catalog is: at the HTTPS address URL, or in the folder
// Dir of this computer, its files beside it; Keys sign it.
type Source struct {
	supplement *supplement
	// For the preinstalled publication on our ISO, request the current
	// authorities only when starting a network read.
	Publication func(context.Context) ([]byte, error)
	authorities []byte
	ServerPin   string
	URL         string
	Dir         string
	// Key is a folder of a USB key, read through osixia-atoll-agent (ReadKey).
	Key  *KeyDir
	Keys []isletfile.Key
	// Token opens a private catalog: "user:secret", or the secret alone.
	Token string
	// Shared means the source is trusted for the whole computer.
	Shared bool
}

// auth is the access to the server of src, nil without a token.
func (s Source) auth() *fetch.Auth {
	if s.Token == "" {
		return nil
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil
	}
	user, secret, ok := strings.Cut(s.Token, ":")
	if !ok {
		user, secret = "atoll", s.Token
	}
	return &fetch.Auth{Host: u.Host, User: user, Secret: secret}
}

// CheckToken tells whether token can open a private catalog.
func CheckToken(token string) error {
	if token == "" {
		return nil
	}
	if a := (Source{URL: "https://example.org/", Token: token}).auth(); a == nil || a.Validate() != nil {
		return ErrToken
	}
	return nil
}

// id names src with its keys: a catalog read with a key is never given
// for the same address with another.
func (s Source) id() string {
	h := sha256.New()
	h.Write([]byte(s.URL + "\x00" + s.Dir))
	if !s.Shared {
		h.Write([]byte("\x00personal"))
	}
	if s.Token != "" {
		h.Write([]byte("\x00authenticated"))
	}
	if s.Publication != nil {
		h.Write([]byte("\x00publication"))
	}
	if s.ServerPin != "" {
		h.Write([]byte("\x00pin:" + s.ServerPin))
	}
	if s.Key != nil {
		h.Write([]byte("\x00key\x00" + s.Key.BusID + "\x00" + s.Key.Dir))
	}
	for _, k := range s.Keys {
		h.Write([]byte("\x00" + k.Publisher + "\x00"))
		h.Write(k.Public)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

// Catalogs caches the last catalog and pending downloads in the source scope.
type Catalogs struct {
	State string
	// Tokens is where the tokens of the private catalogs are kept, the
	// access of the person (ARCHITECTURE.md 12.9): their space, in their
	// vault when they have one; State when unset.
	Tokens string
	// download replaces osixia-atoll-fetch in tests.
	download func(ctx context.Context, path string, r fetch.Request, report func(fetch.Report)) error
	// Hold has osixia-atoll-agent hold the room of an operation
	// (agentclient.Client.HoldRoom); nil, in tests, nothing is held.
	Hold func(ctx context.Context, own, common int64) (context.Context, *agentclient.RoomHold, error)
	// ReadKey reads length bytes at most of the file path of the key busID
	// from offset, through osixia-atoll-agent; nil without keys.
	ReadKey func(ctx context.Context, busID, path string, offset uint64, length uint32) ([]byte, error)

	mu   sync.Mutex
	read map[string]read
}

type read struct {
	s  Signed
	at time.Time
}

// Signed is a catalog read, with the bytes its publisher signed, which
// osixia-atoll-agent verifies itself for an update (ARCHITECTURE.md 12.9).
type Signed struct {
	Catalog   catalog.Catalog
	Raw       []byte
	Signature []byte
	// Fallback is a verified copy kept when the source did not answer.
	Fallback bool
}

// fresh is how long a catalog read is shown again without asking anew.
const fresh = 10 * time.Minute

// staleDownloads are removed after this long without being continued.
const staleDownloads = 7 * 24 * time.Hour

func (c *Catalogs) fetcher() func(context.Context, string, fetch.Request, func(fetch.Report)) error {
	if c.download != nil {
		return c.download
	}
	return fetch.Download
}

// Read gives the catalog of src: read again past fresh, else as it was. On
// a server that does not answer, the last one read from it, if any.
func (c *Catalogs) Read(ctx context.Context, src Source) (catalog.Catalog, error) {
	s, err := c.ReadSigned(ctx, src)
	return s.Catalog, err
}

// ReadSigned is Read, with the bytes signed.
func (c *Catalogs) ReadSigned(ctx context.Context, src Source) (Signed, error) {
	c.mu.Lock()
	if r, ok := c.read[src.id()]; ok && time.Since(r.at) < fresh {
		c.mu.Unlock()
		return r.s, nil
	}
	c.mu.Unlock()
	return c.ReadForUpdate(ctx, src)
}

// ReadForUpdate checks the source even if the interface recently showed
// its catalog. A saved copy still lets it show the last known versions.
func (c *Catalogs) ReadForUpdate(ctx context.Context, src Source) (Signed, error) {
	if src.ServerPin != "" {
		c.mu.Lock()
		delete(c.read, src.id())
		c.mu.Unlock()
	}
	raw, sig, err := c.get(ctx, src)
	if err != nil {
		log.Printf("catalogs: %s: %v", src.where(), err)
		if errors.Is(err, ErrPublication) {
			return Signed{}, ErrPublication
		}
		if errors.Is(err, fetch.ErrReason(fetch.ReasonIdentity)) {
			if src.Publication != nil {
				return Signed{}, ErrPublication
			}
			return Signed{}, ErrIdentity
		}
		if kept, ok := c.kept(src); ok {
			kept.Fallback = true
			return kept, nil
		}
		return Signed{}, ErrUnreachable
	}
	parsed, err := catalog.Parse(raw, sig, src.Keys)
	if err != nil {
		log.Printf("catalogs: %s: %v", src.where(), err)
		if src.ServerPin != "" {
			return Signed{}, ErrIdentity
		}
		return Signed{}, ErrRefused
	}
	got := Signed{Catalog: parsed, Raw: raw, Signature: sig}
	if src.URL != "" {
		c.keep(src, raw, sig)
	}
	c.mu.Lock()
	if c.read == nil {
		c.read = map[string]read{}
	}
	c.read[src.id()] = read{s: got, at: time.Now()}
	c.mu.Unlock()
	return got, nil
}

func (s Source) where() string {
	if s.URL != "" {
		if u, err := url.Parse(s.URL); err == nil {
			return u.Host
		}
	}
	if s.Key.Computer() {
		return "the computer"
	}
	return "a folder"
}

// get gives the catalog and its signature, bounded.
func (c *Catalogs) get(ctx context.Context, src Source) ([]byte, []byte, error) {
	if src.Key != nil {
		raw, err := c.readKeyBounded(ctx, src.Key, catalog.File, catalog.MaxSize)
		if err != nil {
			return nil, nil, err
		}
		sig, err := c.readKeyBounded(ctx, src.Key, catalog.SignatureFile, 128)
		return raw, sig, err
	}
	if src.Dir != "" {
		root, err := os.OpenRoot(src.Dir)
		if err != nil {
			return nil, nil, err
		}
		defer root.Close()
		raw, err := readBounded(root, catalog.File, catalog.MaxSize)
		if err != nil {
			return nil, nil, err
		}
		sig, err := readBounded(root, catalog.SignatureFile, 128)
		return raw, sig, err
	}
	if err := src.preparePublication(ctx); err != nil {
		return nil, nil, err
	}
	sigURL, err := resolve(src.URL, catalog.SignatureFile)
	if err != nil {
		return nil, nil, err
	}
	raw, err := c.index(ctx, src, fetch.Index{URL: src.URL, Max: catalog.MaxSize}, nil)
	if err != nil {
		return nil, nil, err
	}
	sig, err := c.index(ctx, src, fetch.Index{URL: sigURL, Max: 128}, nil)
	return raw, sig, err
}

func (src *Source) preparePublication(ctx context.Context) error {
	if src.Publication == nil {
		return nil
	}
	if !fetch.PublicationURL(src.URL) || src.Token != "" {
		return ErrIdentity
	}
	authorities, err := src.Publication(ctx)
	if err != nil || len(authorities) == 0 {
		return ErrPublication
	}
	src.authorities = authorities
	return nil
}

func (src Source) peer() *fetch.Peer {
	if src.ServerPin == "" {
		return nil
	}
	u, _ := url.Parse(src.URL)
	if u == nil {
		return &fetch.Peer{}
	}
	return &fetch.Peer{Host: u.Host, Pin: src.ServerPin}
}

// A non-nil discovered is only for the first, anonymous catalog request.
func (c *Catalogs) index(ctx context.Context, src Source, ix fetch.Index, discovered *string) ([]byte, error) {
	dir := filepath.Join(c.personalState(), "catalogs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".index-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if err := f.Close(); err != nil {
		return nil, err
	}
	r := fetch.Request{Authorities: src.authorities, Index: &ix, Auth: src.auth(), Peer: src.peer()}
	var report func(fetch.Report)
	if discovered != nil {
		u, err := url.Parse(ix.URL)
		if err != nil || src.Token != "" || r.Peer != nil {
			return nil, ErrAddress
		}
		r.Peer = &fetch.Peer{Host: u.Host}
		report = func(rep fetch.Report) {
			if fetch.ValidPin(rep.Pin) {
				*discovered = rep.Pin
			}
		}
	}
	if err := c.fetcher()(ctx, f.Name(), r, report); err != nil {
		return nil, err
	}
	return readFile(f.Name(), ix.Max)
}

func readBounded(root *os.Root, name string, max int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a file")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = errors.New("too large")
	}
	return b, err
}

func readFile(path string, max int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readBounded(root, filepath.Base(path), max)
}

// ReadKept gives, without the network, the catalog of src as last read: a
// folder, or one of the computer, read again, a server's as kept, nothing for
// a key.
func (c *Catalogs) ReadKept(ctx context.Context, src Source) (Signed, error) {
	if src.Dir != "" || src.Key.Computer() {
		return c.ReadSigned(ctx, src)
	}
	if kept, ok := c.kept(src); ok {
		return kept, nil
	}
	return Signed{}, ErrUnreachable
}

// Keep personal sources and authenticated downloads inside the person's space.
func (c *Catalogs) sourceState(src Source) string {
	if src.Shared && src.Token == "" && src.Dir == "" && src.Key == nil {
		return c.State
	}
	return c.personalState()
}

// kept rechecks the last catalog in the current scope only.
func (c *Catalogs) kept(src Source) (Signed, bool) {
	if src.URL == "" {
		return Signed{}, false
	}
	base := filepath.Join(c.sourceState(src), "catalogs", src.id())
	raw, err := readFile(base+".json", catalog.MaxSize)
	if err != nil {
		return Signed{}, false
	}
	sig, err := readFile(base+".sig", 128)
	if err != nil {
		return Signed{}, false
	}
	got, err := catalog.Parse(raw, sig, src.Keys)
	if err != nil {
		return Signed{}, false
	}
	return Signed{Catalog: got, Raw: raw, Signature: sig}, true
}

// keep writes the catalog then its signature, each by a rename.
func (c *Catalogs) keep(src Source, raw, sig []byte) {
	state := c.sourceState(src)
	if err := os.MkdirAll(filepath.Join(state, "catalogs"), 0700); err != nil {
		log.Printf("catalogs: keep: %v", err)
		return
	}
	base := filepath.Join(state, "catalogs", src.id())
	for _, f := range []struct {
		path string
		b    []byte
	}{{base + ".json", raw}, {base + ".sig", sig}} {
		if err := os.WriteFile(f.path+".new", f.b, 0o600); err != nil {
			log.Printf("catalogs: keep: %v", err)
			return
		}
		if err := os.Rename(f.path+".new", f.path); err != nil {
			log.Printf("catalogs: keep: %v", err)
			return
		}
	}
}

// resolve gives the address of a part, relative to the catalog at base.
func resolve(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return b.ResolveReference(r).String(), nil
}

// Expect is what the import accepts of the file of it, listed in c: the
// same name, version, system and disk, over the same islet, forbidding its
// person nothing the catalog did not tell, signed by the key of the publisher
// of the catalog.
func Expect(c catalog.Catalog, it catalog.Item) func(isletfile.Manifest, bool) error {
	return func(m isletfile.Manifest, verified bool) error {
		told := m.Wishes.Told()
		switch {
		case !verified || m.Publisher == nil || m.Publisher.ID != c.Publisher:
			return errors.New("not signed by the publisher of the catalog")
		case m.Name != it.Name || m.Version != it.Version || m.System != it.System || m.Architecture != it.Architecture:
			return errors.New("another islet")
		case it.Islet != "" && m.Publisher.Islet != it.Islet:
			return errors.New("another islet of its publisher")
		case it.Disk != "" && m.Disk.SHA256 != it.Disk:
			return errors.New("another disk")
		case !reflect.DeepEqual(m.From, it.From):
			return errors.New("another islet under it")
		case told.NoReset && !it.NoReset || told.NoRemoval && !it.NoRemoval:
			return errors.New("forbids what the catalog does not tell")
		}
		return nil
	}
}

// ParentOf finds in c the islet it is a layer over (ARCHITECTURE.md 12.9).
func ParentOf(c catalog.Catalog, it catalog.Item) (catalog.Item, bool) {
	if i := c.ParentIndex(it); i >= 0 {
		return c.Items[i], true
	}
	return catalog.Item{}, false
}

// Open gives the file of it, listed in the catalog of src, to import:
// downloaded first, resumed if begun, from a server; read in place from a
// folder. What it gives is checked against the print of the whole file as
// it is read, and reports the download. done removes what was downloaded,
// once the file is imported.
func (c *Catalogs) Open(ctx context.Context, src Source, it catalog.Item, report func(done, total int64)) (file io.ReadCloser, done func(), err error) {
	return c.OpenPaced(ctx, src, it, 0, report)
}

// OpenPaced is Open, a download from a server kept under rate bytes per
// second (fetch.Request.Rate), 0 for none: in the background.
func (c *Catalogs) OpenPaced(ctx context.Context, src Source, it catalog.Item, rate int64, report func(done, total int64)) (file io.ReadCloser, done func(), err error) {
	if src.supplement != nil {
		if remote, ok := src.supplement.items[identity(it)]; ok {
			src, it = src.supplement.source, remote
		}
	}
	if src.Key != nil {
		return c.openInKey(ctx, src, it)
	}
	if src.Dir != "" {
		return c.openInFolder(src, it)
	}
	// A cached listing can be displayed offline. Before a personal download,
	// including through a mirror, require a live signed offer for this item.
	if src.ServerPin != "" {
		s, err := c.ReadForUpdate(ctx, src)
		if err != nil {
			return nil, nil, err
		}
		if s.Fallback {
			return nil, nil, ErrUnreachable
		}
		if !slices.ContainsFunc(s.Catalog.Items, func(current catalog.Item) bool {
			return current.ID == it.ID && current.Architecture == it.Architecture && current.Version == it.Version && current.SHA256 == it.SHA256 && reflect.DeepEqual(current.Parts, it.Parts)
		}) {
			return nil, nil, ErrRefused
		}
	}
	state := c.sourceState(src)
	dir := filepath.Join(state, "downloads")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	name := it.SHA256 + isletfile.Extension
	c.removeStale(dir, name)
	path := filepath.Join(dir, name)
	var have int64
	if info, err := os.Lstat(path); err == nil {
		have = info.Size()
	}
	// The file, the disk the import copies out of it, then the copy kept of
	// it, for the computer or for the person alone.
	var hold *agentclient.RoomHold
	left := func(have int64) (own, common int64) {
		if have = min(max(have, 0), it.Size); src.Shared {
			return 2*it.Size - have, it.Size
		}
		return 3*it.Size - have, 0
	}
	if c.Hold != nil {
		own, common := left(have)
		if ctx, hold, err = c.Hold(ctx, own, common); err != nil {
			return nil, nil, err
		}
		defer func() {
			if err = hold.End(err); agentclient.NoRoom(err) {
				// What came gives its room back, rather than wait for more.
				os.Remove(path)
			}
		}()
	}
	if err := src.preparePublication(ctx); err != nil {
		return nil, nil, err
	}
	r := fetch.Request{Authorities: src.authorities, Auth: src.auth(), Rate: rate, Peer: src.peer()}
	for _, p := range it.Parts {
		part := fetch.Part{Size: p.Size, SHA256: p.SHA256}
		for _, u := range p.URLs {
			if full, err := resolve(src.URL, u); err == nil && fetch.ValidURL(full) == nil && (src.Publication == nil || fetch.PublicationURL(full)) {
				part.URLs = append(part.URLs, full)
			}
		}
		if len(part.URLs) == 0 {
			return nil, nil, ErrDownload
		}
		r.Parts = append(r.Parts, part)
	}
	if err := c.fetcher()(ctx, path, r, func(rep fetch.Report) {
		hold.Left(left(rep.Done))
		if report != nil {
			report(rep.Done, rep.Total)
		}
	}); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		log.Printf("catalogs: download %s: %v", it.ID, err)
		if errors.Is(err, fetch.ErrReason(fetch.ReasonIdentity)) {
			return nil, nil, ErrIdentity
		}
		if errors.Is(err, fetch.ErrReason(fetch.ReasonRefused)) {
			// What came is wrong: not kept for a resumption.
			os.Remove(path)
			return nil, nil, ErrFile
		}
		return nil, nil, ErrDownload
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	return checked(f, f, it), func() { os.Remove(path) }, nil
}

// openInFolder reads the parts of it in the folder of its catalog, one
// after the other, never out of it.
func (c *Catalogs) openInFolder(src Source, it catalog.Item) (io.ReadCloser, func(), error) {
	root, err := os.OpenRoot(src.Dir)
	if err != nil {
		return nil, nil, err
	}
	var readers []io.Reader
	var files []io.Closer
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
		root.Close()
	}
	for _, p := range it.Parts {
		var opened *os.File
		for _, u := range p.URLs {
			ref, err := url.Parse(u)
			if err != nil || ref.Scheme != "" || ref.Host != "" {
				continue
			}
			name := path.Clean(ref.Path)
			if strings.HasPrefix(name, "../") || name == ".." || path.IsAbs(name) {
				continue
			}
			f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				continue
			}
			if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != p.Size {
				f.Close()
				continue
			}
			opened = f
			break
		}
		if opened == nil {
			closeAll()
			return nil, nil, ErrFile
		}
		files = append(files, opened)
		readers = append(readers, io.LimitReader(opened, p.Size))
	}
	return checked(io.MultiReader(readers...), closerFunc(closeAll), it), func() {}, nil
}

type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }

// checked reads r, refusing at its end a file that is not it: its size,
// then its print.
func checked(r io.Reader, closer io.Closer, it catalog.Item) io.ReadCloser {
	return &checkedReader{r: io.LimitReader(r, it.Size+1), closer: closer, sum: sha256.New(), size: it.Size, want: it.SHA256}
}

type checkedReader struct {
	r      io.Reader
	closer io.Closer
	sum    interface {
		io.Writer
		Sum([]byte) []byte
	}
	n, size int64
	want    string
}

func (c *checkedReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	c.sum.Write(b[:n])
	if c.n > c.size {
		return 0, ErrFile
	}
	if err == io.EOF && (c.n != c.size || hex.EncodeToString(c.sum.Sum(nil)) != c.want) {
		return n, ErrFile
	}
	return n, err
}

func (c *checkedReader) Close() error { return c.closer.Close() }

// removeStale removes the downloads left for too long, but keep.
func (c *Catalogs) removeStale(dir, keep string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || e.Name() == keep || time.Since(info.ModTime()) < staleDownloads {
			continue
		}
		os.Remove(filepath.Join(dir, e.Name()))
	}
}

// ReadCandidate reads the catalog at address with the key the person gave,
// before it is trusted: nothing of it is kept.
func (c *Catalogs) ReadCandidate(ctx context.Context, address string, key ed25519.PublicKey, token string) (catalog.Catalog, error) {
	if fetch.ValidURL(address) != nil {
		return catalog.Catalog{}, ErrAddress
	}
	if err := CheckToken(token); err != nil {
		return catalog.Catalog{}, err
	}
	src := Source{URL: address, Token: token}
	raw, sig, err := c.get(ctx, src)
	if err != nil {
		log.Printf("catalogs: candidate %s: %v", src.where(), err)
		return catalog.Catalog{}, ErrUnreachable
	}
	got, err := catalog.ParseCandidate(raw, sig, key)
	if err != nil {
		log.Printf("catalogs: candidate %s: %v", src.where(), err)
		return catalog.Catalog{}, ErrRefused
	}
	return got, nil
}

// ParseKey reads a public key as a publisher gives it, 64 hexadecimal
// characters, spaces ignored.
func ParseKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, ErrKey
	}
	return b, nil
}

// Latest gives the last version of each file of c, in the order of the
// catalog: a publication adds its files after those before it, which stay
// for the islets over a former base, and for the history.
func Latest(c catalog.Catalog, architecture string) []catalog.Item {
	last := map[string]int{}
	for i, it := range c.Items {
		if it.Architecture == architecture {
			last[it.ID] = i
		}
	}
	var out []catalog.Item
	for i, it := range c.Items {
		if it.Architecture == architecture && last[it.ID] == i {
			out = append(out, it)
		}
	}
	return out
}

// CatalogPath is where a catalog is under the host the person types, as the
// /v2/ of a registry of Docker: the version of its format in the path, so
// that a server keeps the former one for the computers not updated yet.
const CatalogPath = "/v1/" + catalog.File

// CatalogURL is the address of the catalog the person typed: its host
// alone, as islets.atoll.osixia.net, is its CatalogPath there; a folder,
// CatalogPath in it; a whole address ending in .json, as the registry of
// GitLab gives, stays. Never plain HTTP, which is refused rather than
// changed.
func CatalogURL(typed string) (string, error) {
	typed = strings.TrimSpace(typed)
	lower := strings.ToLower(typed)
	switch {
	case typed == "", strings.HasPrefix(lower, "http://"):
		return "", ErrAddress
	case !strings.HasPrefix(lower, "https://"):
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.ForceQuery {
		return "", ErrAddress
	}
	if strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), fetch.PublicationHost) && (u.Port() == "" || u.Port() == "443") {
		u.Host = fetch.PublicationHost
	}
	if !strings.HasSuffix(strings.ToLower(u.Path), ".json") {
		u.Path = strings.TrimRight(u.Path, "/") + CatalogPath
	}
	if fetch.ValidURL(u.String()) != nil {
		return "", ErrAddress
	}
	return u.String(), nil
}

func (c *Catalogs) personalState() string {
	if c.Tokens != "" {
		return c.Tokens
	}
	return c.State
}

// KeyDir is the folder of a catalog on a USB key (ARCHITECTURE.md 12.4): the
// key by its bus identifier, the folder as the key names it, partition
// first. Read through osixia-atoll-agent, never mounted here.
type KeyDir struct{ BusID, Dir string }

// Computer tells a catalog of the computer, kept with its organization
// file (ComputerCatalogs).
func (k *KeyDir) Computer() bool {
	return k != nil && k.BusID == installmedia.KeptCatalogsBus
}

// ComputerCatalogs are the catalogs of the computer, kept by the
// installation with its organization file (ARCHITECTURE.md 6.0): a
// catalog key always plugged in, read through osixia-atoll-agent, with no
// more trust. None without the agent, or on a computer not installed from
// an organization's ISO with catalogs. Each is found by its signature,
// which osixia-atoll-agent gives for the catalogs in order, until one it
// does not have; it gives only those it decides public, never a private
// one, which it does not count either.
func (c *Catalogs) ComputerCatalogs(ctx context.Context) []*KeyDir {
	if c.ReadKey == nil {
		return nil
	}
	var dirs []*KeyDir
	for i := range installmedia.MaxKeptCatalogs {
		k := &KeyDir{BusID: installmedia.KeptCatalogsBus, Dir: strconv.Itoa(i)}
		p, _ := keyName(k, catalog.SignatureFile)
		if b, err := c.ReadKey(ctx, k.BusID, p, 0, 1); err != nil || len(b) == 0 {
			break
		}
		dirs = append(dirs, k)
	}
	return dirs
}

// keyPart is what is read of a key at once (osixia-atoll-agent's maxIsletPart).
const keyPart = 128 << 10

// ErrNoKeyReader: the keys cannot be read here.
var ErrNoKeyReader = errors.New("Les clés USB ne peuvent pas être lues ici.")

// keyName is the path on the key of the file name of the catalog folder,
// never out of it.
func keyName(k *KeyDir, name string) (string, bool) {
	name = path.Clean(name)
	if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) || strings.Contains(name, "/") {
		return "", false
	}
	return k.Dir + "/" + name, true
}

// readKeyBounded reads the file name of the folder k, at most max bytes.
func (c *Catalogs) readKeyBounded(ctx context.Context, k *KeyDir, name string, max int64) ([]byte, error) {
	if c.ReadKey == nil {
		return nil, ErrNoKeyReader
	}
	p, ok := keyName(k, name)
	if !ok {
		return nil, ErrFile
	}
	var b []byte
	for {
		part, err := c.ReadKey(ctx, k.BusID, p, uint64(len(b)), keyPart)
		if err != nil {
			return nil, err
		}
		if len(part) == 0 {
			return b, nil
		}
		if b = append(b, part...); int64(len(b)) > max {
			return nil, errors.New("too large")
		}
	}
}

// openInKey reads the parts of it in the folder of its catalog on the key,
// one after the other, each exactly its size, as openInFolder does.
func (c *Catalogs) openInKey(ctx context.Context, src Source, it catalog.Item) (io.ReadCloser, func(), error) {
	if c.ReadKey == nil {
		return nil, nil, ErrNoKeyReader
	}
	var readers []io.Reader
	for _, p := range it.Parts {
		name := ""
		for _, u := range p.URLs {
			ref, err := url.Parse(u)
			if err != nil || ref.Scheme != "" || ref.Host != "" {
				continue
			}
			if n, ok := keyName(src.Key, ref.Path); ok {
				name = n
				break
			}
		}
		if name == "" {
			return nil, nil, ErrFile
		}
		readers = append(readers, &keyReader{ctx: ctx, read: c.ReadKey, busID: src.Key.BusID, path: name, size: p.Size})
	}
	return checked(io.MultiReader(readers...), closerFunc(func() {}), it), func() {}, nil
}

// keyReader reads a file of a key, exactly size bytes: shorter, it fails.
type keyReader struct {
	ctx         context.Context
	read        func(ctx context.Context, busID, path string, offset uint64, length uint32) ([]byte, error)
	busID, path string
	size, done  int64
	buffer      []byte
}

func (r *keyReader) Read(p []byte) (int, error) {
	if len(r.buffer) == 0 {
		if r.done >= r.size {
			return 0, io.EOF
		}
		part, err := r.read(r.ctx, r.busID, r.path, uint64(r.done), uint32(min(int64(keyPart), r.size-r.done)))
		if err != nil {
			return 0, err
		}
		if len(part) == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		r.buffer = part
	}
	n := copy(p, r.buffer)
	r.buffer = r.buffer[n:]
	r.done += int64(n)
	return n, nil
}

// Preferred proposes the latest native variant of each islet, or a runnable
// fallback when no native variant of that islet exists in this catalog.
func Preferred(c catalog.Catalog, host string) []catalog.Item {
	chosen := map[string]string{}
	for _, it := range c.Items {
		if !isletarch.Runnable(host, it.System, it.Architecture) {
			continue
		}
		if chosen[it.ID] == "" || it.Architecture == host {
			chosen[it.ID] = it.Architecture
		}
	}
	var out []catalog.Item
	for _, arch := range []string{host, "arm64"} {
		if arch == "arm64" && host == "arm64" {
			continue
		}
		for _, it := range Latest(c, arch) {
			if chosen[it.ID] == arch {
				out = append(out, it)
			}
		}
	}
	return out
}

func PreferredArchitecture(c catalog.Catalog, host string, match func(catalog.Item) bool) string {
	for _, it := range Preferred(c, host) {
		if match(it) {
			return it.Architecture
		}
	}
	return ""
}

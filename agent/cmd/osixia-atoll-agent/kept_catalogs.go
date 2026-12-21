package main

import (
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The catalogues staged from the ISO and USB keys belong to the computer.
// Copying them grants no trust. They are served as a
// catalogue key always plugged in and with no more trust (ARCHITECTURE.md
// 6.0): the interface reads them as it reads a key's (readIslet), under
// installmedia.KeptCatalogsBus, and checks their signatures and the files
// as for any import. osixia-atoll-agent gives their files unread, only those
// a key gives (partRead), never out of their folders, and adds none of their
// islets.
//
// The public ones are given to every person: those signed by the key of a
// catalogue of the whole computer, one of its `publicCatalogs` or,
// without it, one preinstalled, not revoked. A private one, signed by the
// key of a private catalogue the policy of the person served gives her
// (ARCHITECTURE.md 12.9), is given to her alone; to the others it is
// neither given nor counted, they know nothing of it: the numbers count the
// catalogues of the person served alone. osixia-atoll-agent decides it,
// from the person it serves and reading the catalogue strictly
// (catalog.Parse, as it does for an update), never the interface.

// maxKeptEntries bounds the entries of the catalogues folder looked at for
// the catalogues in it: a catalogue at its root lists its files there too.
const maxKeptEntries = 4096

var errKeptCatalog = errors.New("Ce fichier ne peut pas être lu.")

// keptCatalogs reads the catalogues of the folder dir. The folder is the
// installation's, which nothing changes after: listed once, at the first
// reading that finds it.
type keptCatalogs struct {
	dir string
	// organization is the configuration of the organisation of the moment.
	organization func() policy.Organization
	// given are the private catalogues the policy of the person served
	// gives her, nil for none.
	given func() []catalogtrust.Catalog

	mu      sync.Mutex
	listed  bool
	folders []string
	// public tells, by folder, whether the keys of trust named, those of
	// the whole computer and of the person served, sign it: asked again
	// when they change.
	public map[string]keptTrust
}

type keptTrust struct {
	keys         string
	availability []byte
}

// list gives the folders of the catalogues, "." for dir itself, in order.
func (k *keptCatalogs) list() ([]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.listed {
		return k.folders, nil
	}
	root, err := os.OpenRoot(k.dir)
	if errors.Is(err, fs.ErrNotExist) {
		// No catalogues kept at installation.
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDir(maxKeptEntries)
	f.Close()
	if err != nil && err != io.EOF {
		return nil, err
	}
	var folders []string
	if holdsCatalog(root, ".") {
		folders = append(folders, ".")
	}
	var names []string
	for _, e := range entries {
		// A folder itself, never a link to one.
		if e.Type().IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if len(folders) == installmedia.MaxKeptCatalogs {
			log.Printf("kept catalogs: more than %d, the others left out", installmedia.MaxKeptCatalogs)
			break
		}
		if holdsCatalog(root, name) {
			folders = append(folders, name)
		}
	}
	k.folders, k.listed = folders, true
	return folders, nil
}

// visible gives the folders of the catalogues of the person served, the
// public ones and her private ones, in order.
func (k *keptCatalogs) visible() ([]string, error) {
	folders, err := k.list()
	if err != nil {
		return nil, err
	}
	var o policy.Organization
	if k.organization != nil {
		o = k.organization()
	}
	var given []catalogtrust.Catalog
	if k.given != nil {
		given = k.given()
	}
	keys := trustedKeys(catalogtrust.File{}, o, given)
	id := keysID(keys)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.public == nil {
		k.public = map[string]keptTrust{}
	}
	var out []string
	for _, f := range folders {
		t, ok := k.public[f]
		if !ok || t.keys != id {
			t = keptTrust{keys: id, availability: k.availability(f, keys)}
			k.public[f] = t
		}
		if t.availability != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// Report presence only for a trusted catalogue. No archive is opened.
func (k *keptCatalogs) availability(folder string, keys []isletfile.Key) []byte {
	if len(keys) == 0 {
		return nil
	}
	root, err := os.OpenRoot(filepath.Join(k.dir, folder))
	if err != nil {
		return nil
	}
	defer root.Close()
	raw, err := readRootBounded(root, catalog.File, catalog.MaxSize)
	if err != nil {
		return nil
	}
	sig, err := readRootBounded(root, catalog.SignatureFile, 128)
	if err != nil {
		return nil
	}
	c, err := catalog.Parse(raw, sig, keys)
	if err != nil {
		log.Printf("kept catalogs: %s not given: %v", folder, err)
		return nil
	}
	print := sha256.Sum256(raw)
	result := make([]byte, sha256.Size+len(c.Items))
	copy(result, print[:])
	for i, it := range c.Items {
		for _, p := range it.Parts {
			name, ok := p.BesideName()
			if !ok || !partRead(name) {
				continue
			}
			// A partial file or a read error must not trigger a download.
			if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
				result[sha256.Size+i] = 1
				break
			}
		}
	}
	return result
}

func readRootBounded(root *os.Root, name string, max int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errKeptCatalog
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = errKeptCatalog
	}
	return b, err
}

// keysID names a list of keys.
func keysID(keys []isletfile.Key) string {
	h := sha256.New()
	for _, key := range keys {
		h.Write([]byte(key.Publisher + "\x00"))
		h.Write(key.Public)
	}
	return string(h.Sum(nil))
}

// holdsCatalog tells whether the folder dir of root has a catalogue file,
// unread.
func holdsCatalog(root *os.Root, dir string) bool {
	info, err := root.Lstat(path.Join(dir, catalog.File))
	return err == nil && info.Mode().IsRegular()
}

// read serves a reading of a part of a file of a kept catalogue, as
// readIslet does for a key's.
func (k *keptCatalogs) read(r *agentv1.Request) *agentv1.Response {
	data, err := k.readPart(r)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("kept catalogs: %v", err)
		}
		return &agentv1.Response{Error: errKeptCatalog.Error()}
	}
	return &agentv1.Response{UsbData: data}
}

func (k *keptCatalogs) readPart(r *agentv1.Request) ([]byte, error) {
	if r.UsbFile == nil || r.UsbLength == 0 || r.UsbLength > maxIsletPart || r.UsbOffset > 1<<62 {
		return nil, errKeptCatalog
	}
	index, name, ok := strings.Cut(r.UsbFile.Path, "/")
	n, err := strconv.Atoi(index)
	if !ok || err != nil || strconv.Itoa(n) != index || n < 0 || n >= installmedia.MaxKeptCatalogs ||
		name == "" || strings.Contains(name, "/") || name == "." || name == ".." || (name != installmedia.KeptAvailability && !partRead(name)) {
		return nil, errKeptCatalog
	}
	folders, err := k.visible()
	if err != nil {
		return nil, err
	}
	if n >= len(folders) {
		return nil, fs.ErrNotExist
	}
	if name == installmedia.KeptAvailability {
		k.mu.Lock()
		data := k.public[folders[n]].availability
		k.mu.Unlock()
		if data == nil {
			return nil, errKeptCatalog
		}
		start := min(uint64(len(data)), r.UsbOffset)
		return slices.Clone(data[start:min(uint64(len(data)), start+uint64(r.UsbLength))]), nil
	}
	root, err := os.OpenRoot(filepath.Join(k.dir, folders[n]))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errKeptCatalog
	}
	data := make([]byte, r.UsbLength)
	got, err := f.ReadAt(data, int64(r.UsbOffset))
	if err != nil && err != io.EOF {
		return nil, err
	}
	return data[:got], nil
}

// keptCatalogsRead tells whether r reads a file of the kept catalogues.
func keptCatalogsRead(r *agentv1.Request) bool {
	return r.Action == agentv1.Action_ACTION_USB_READ && r.UsbFile != nil && r.UsbFile.BusId == installmedia.KeptCatalogsBus
}

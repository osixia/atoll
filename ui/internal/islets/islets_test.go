package islets

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

type machines struct {
	defined map[string]Record
	fail    error
}

func (m *machines) Defined(_ context.Context, id string) (bool, error) {
	_, ok := m.defined[id]
	return ok, nil
}

func (m *machines) Define(_ context.Context, r Record, _ Paths) error {
	if m.fail != nil {
		return m.fail
	}
	m.defined[r.ID] = r
	return nil
}

var testDisk = []byte("a disk")

func testManifest() isletfile.Manifest {
	sum := sha256.Sum256(testDisk)
	return isletfile.Manifest{Format: isletfile.Format, Name: "Debian", Version: "1", System: "linux", Architecture: "amd64",
		Created: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		Disk:    isletfile.Disk{Size: int64(len(testDisk)), Capacity: 1 << 30, SHA256: hex.EncodeToString(sum[:])},
		Wishes:  isletfile.Wishes{MemoryMiB: 1024, CPUs: 2, Screens: 1, Backups: true}}
}

func file(t *testing.T, m isletfile.Manifest, disk []byte, sign func([]byte) []byte) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, data []byte) {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("manifest.json", raw)
	if sign != nil {
		add("manifest.sig", sign(raw))
	}
	add("disk.qcow2", disk)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newStore(t *testing.T) (*Store, *machines) {
	t.Helper()
	m := &machines{defined: map[string]Record{}}
	common := t.TempDir()
	s := &Store{Dir: t.TempDir(), Slots: []string{"islet-1", "islet-2"}, Machines: m,
		ImagesDir:  filepath.Join(common, "images"),
		Unverified: func() bool { return true },
		inspect:    func(context.Context, string, int64) error { return nil }}
	// osixia-atoll-agent, which makes and switches the disks (ARCHITECTURE.md 11.1),
	// and removes the definition of an islet it no longer trusts.
	s.Release = func(_ context.Context, id string) error {
		delete(m.defined, id)
		return nil
	}
	s.SwitchVersion = func(context.Context, string) error { return nil }
	s.Keep = func(_ context.Context, manifest, signature []byte, disk string, _ func(int64, int64)) error {
		return keepAsAgent(s, manifest, signature, disk)
	}
	return s, m
}

// keepAsAgent keeps an image as osixia-atoll-agent does
// (isletimages.Keep): a copy, under its print, read only.
func keepAsAgent(s *Store, manifest, signature []byte, disk string) error {
	m, _, err := isletfile.VerifyManifest(manifest, signature, s.keys())
	if err != nil {
		return err
	}
	dir := s.ImagesDir
	b, err := os.ReadFile(disk)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != m.Disk.SHA256 {
		return errors.New("not the disk of its manifest")
	}
	kept := filepath.Join(dir, m.Disk.SHA256)
	if err := os.MkdirAll(kept, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{referenceFile: b, imageManifest: manifest}
	if len(signature) > 0 {
		files[imageSignature] = signature
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(kept, name), data, 0o444); err != nil {
			return err
		}
	}
	return nil
}

func nothing(Progress) {}

// entries lists the directory of the islets, in which an import stopped must
// leave nothing behind.
func entries(t *testing.T, s *Store) []string {
	t.Helper()
	list, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range list {
		// The images, shared by the islets, are looked at apart (images).
		if e.Name() != imagesDir {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestImport(t *testing.T) {
	s, m := newStore(t)
	var phases []Phase
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), func(p Progress) { phases = append(phases, p.Phase) })
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "islet-1" || r.Verified || r.Publisher != "" {
		t.Fatalf("record %+v", r)
	}
	if _, ok := m.defined["islet-1"]; !ok {
		t.Fatal("no VM defined")
	}
	got, err := os.ReadFile(s.Paths("islet-1").Reference)
	if err != nil || !bytes.Equal(got, testDisk) {
		t.Fatalf("reference: %q, %v", got, err)
	}
	info, err := os.Stat(s.Paths("islet-1").Reference)
	if err != nil || info.Mode().Perm() != 0o444 || !strings.HasPrefix(s.Paths("islet-1").Reference, s.ImagesDir) {
		t.Fatalf("reference mode %v, %v", info.Mode(), err)
	}
	if names := entries(t, s); len(names) != 1 || names[0] != "islet-1" {
		t.Fatalf("left %v", names)
	}
	if exists(filepath.Join(s.Dir, "islet-1", imageDir)) {
		t.Fatal("a copy of the image left in the islet")
	}
	if len(phases) == 0 {
		t.Fatal("no progress")
	}
	if len(s.List()) != 1 {
		t.Fatal("not listed")
	}
}

func TestIdentifierNeverComesFromTheFile(t *testing.T) {
	s, _ := newStore(t)
	m := testManifest()
	m.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "islet-2"}
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, m, testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "islet-1" {
		t.Fatalf("id %q", r.ID)
	}
}

func TestRefusedLeavesNothing(t *testing.T) {
	inspectFails := func(s *Store) {
		s.inspect = func(context.Context, string, int64) error { return errors.New("a parent file") }
	}
	errNoRoom := agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, "Il manque 1 Go sur cet ordinateur.")
	noRoom := func(s *Store) {
		s.Hold = func(ctx context.Context, own, common int64) (context.Context, *agentclient.RoomHold, error) {
			// Its own file: the copy kept goes in the space of the person too.
			if size := int64(len(testDisk)); own != 2*size || common != 0 {
				t.Errorf("%d bytes in the space, %d out of it", own, common)
			}
			return ctx, nil, errNoRoom
		}
	}
	wrong := testManifest()
	wrong.Disk.SHA256 = strings.Repeat("0", 64)
	for name, c := range map[string]struct {
		manifest isletfile.Manifest
		prepare  func(*Store)
		want     error
	}{
		"print of another disk": {manifest: wrong, want: ErrRefused},
		"disk inspection":       {manifest: testManifest(), prepare: inspectFails, want: ErrRefused},
		"no room":               {manifest: testManifest(), prepare: noRoom, want: errNoRoom},
		"unverified refused":    {manifest: testManifest(), prepare: func(s *Store) { s.Unverified = func() bool { return false } }, want: ErrUnverified},
		"no slot":               {manifest: testManifest(), prepare: func(s *Store) { s.Slots = nil }, want: ErrFull},
	} {
		t.Run(name, func(t *testing.T) {
			s, m := newStore(t)
			if c.prepare != nil {
				c.prepare(s)
			}
			_, err := s.Import(context.Background(), bytes.NewReader(file(t, c.manifest, testDisk, nil)), nothing)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v", err)
			}
			if names := entries(t, s); len(names) != 0 {
				t.Fatalf("left %v", names)
			}
			if len(m.defined) != 0 || len(s.List()) != 0 {
				t.Fatalf("defined %v, listed %v", m.defined, s.List())
			}
		})
	}
}

func TestDefineFailureLeavesNothing(t *testing.T) {
	s, m := newStore(t)
	m.fail = errors.New("libvirt")
	if _, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing); err == nil {
		t.Fatal("no error")
	}
	if names := entries(t, s); len(names) != 0 {
		t.Fatalf("left %v", names)
	}
}

func TestStopped(t *testing.T) {
	s, _ := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Import(ctx, bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if names := entries(t, s); len(names) != 0 {
		t.Fatalf("left %v", names)
	}
}

func TestSignedIsletTwice(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, ed25519.SeedSize)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	s, _ := newStore(t)
	s.Keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	m := testManifest()
	m.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "debian"}
	data := file(t, m, testDisk, func(raw []byte) []byte {
		id := isletfile.KeyID(public)
		return append(id[:], ed25519.Sign(private, append([]byte("osixia-atoll-islet-manifest-v1\x00"), raw...))...)
	})
	r, err := s.Import(context.Background(), bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verified || r.Publisher != "osixia" {
		t.Fatalf("record %+v", r)
	}
	// Added again, one instance more of the same image, its disk shared.
	second, err := s.Import(context.Background(), bytes.NewReader(data), nothing)
	if err != nil || second.ID == r.ID || second.Image != r.Image || s.Paths(second.ID).Reference != s.Paths(r.ID).Reference || s.Paths(second.ID).Disk == s.Paths(r.ID).Disk {
		t.Fatalf("second: %+v, %v", second, err)
	}
}

func TestNamesStayUnique(t *testing.T) {
	s, _ := newStore(t)
	s.NameTaken = func(name string) bool { return name == "Debian" }
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "Debian 2" {
		t.Fatalf("name %q", r.Name)
	}
	r, err = s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "Debian 3" {
		t.Fatalf("name %q", r.Name)
	}
}

func TestRemove(t *testing.T) {
	s, m := newStore(t)
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(context.Background(), r.ID); err != nil {
		t.Fatal(err)
	}
	if names := entries(t, s); len(names) != 0 {
		t.Fatalf("left %v", names)
	}
	if len(m.defined) != 0 || len(s.List()) != 0 {
		t.Fatalf("defined %v, listed %v", m.defined, s.List())
	}
	if err := s.Remove(context.Background(), r.ID); !errors.Is(err, ErrUnknown) {
		t.Fatalf("got %v", err)
	}
	// Its slot is free again.
	again, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil || again.ID != r.ID {
		t.Fatalf("%+v, %v", again, err)
	}
}

func TestLoadFinishesWhatWasInterrupted(t *testing.T) {
	s, m := newStore(t)
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	// An import stopped, a removal stopped, and a definition without directory.
	if err := os.MkdirAll(filepath.Join(s.Dir, preparation), 0o700); err != nil {
		t.Fatal(err)
	}
	m.defined["islet-2"] = Record{ID: "islet-2"}
	if err := os.MkdirAll(filepath.Join(s.Dir, removing+"islet-2"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The VM of the islet was lost.
	delete(m.defined, r.ID)
	fresh := &Store{Dir: s.Dir, Slots: s.Slots, Machines: m, Unverified: s.Unverified, Release: s.Release}
	if err := fresh.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if names := entries(t, s); len(names) != 1 || names[0] != r.ID {
		t.Fatalf("left %v", names)
	}
	if len(fresh.List()) != 1 || fresh.List()[0].ID != r.ID {
		t.Fatalf("listed %v", fresh.List())
	}
	if _, ok := m.defined[r.ID]; !ok {
		t.Fatal("VM not defined again")
	}
	if _, ok := m.defined["islet-2"]; ok {
		t.Fatal("definition left")
	}
}

func TestPreview(t *testing.T) {
	s, _ := newStore(t)
	m, verified, err := s.Preview(bytes.NewReader(file(t, testManifest(), testDisk, nil)))
	if err != nil || verified || m.Name != "Debian" {
		t.Fatalf("%+v, %v, %v", m, verified, err)
	}
	if _, _, err := s.Preview(strings.NewReader("not an islet")); !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v", err)
	}
	s.Unverified = func() bool { return false }
	if _, _, err := s.Preview(bytes.NewReader(file(t, testManifest(), testDisk, nil))); !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
}

func TestInspectionRules(t *testing.T) {
	good := func() inspection {
		i := inspection{Format: "qcow2", VirtualSize: 100}
		i.FormatSpecific.Type = "qcow2"
		return i
	}
	if err := good().Check(100); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*inspection){
		"other format":   func(i *inspection) { i.Format = "raw" },
		"other capacity": func(i *inspection) { i.VirtualSize = 1 },
		"parent":         func(i *inspection) { i.BackingFilename = "/etc/shadow" },
		"full parent":    func(i *inspection) { i.FullBackingFilename = "/etc/shadow" },
		"data file":      func(i *inspection) { i.FormatSpecific.Data.DataFile = "/dev/sda" },
		"encrypted":      func(i *inspection) { i.Encrypted = true },
		"dirty":          func(i *inspection) { i.DirtyFlag = true },
		"corrupt":        func(i *inspection) { i.FormatSpecific.Data.Corrupt = true },
		"snapshots":      func(i *inspection) { i.Snapshots = json.RawMessage(`[{"name":"x"}]`) },
	} {
		t.Run(name, func(t *testing.T) {
			i := good()
			edit(&i)
			if i.Check(100) == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// Against the real qemu-img: the traps of a disk are refused by Inspect, without
// their target being read.
func TestInspectRealDisks(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("no qemu-img")
	}
	dir := t.TempDir()
	create := func(name string, args ...string) string {
		path := filepath.Join(dir, name)
		full := append([]string{"create", "-q", "-f", "qcow2"}, args...)
		full = append(full, path, "1048576")
		if out, err := exec.Command(qemuImg, full...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return path
	}
	ctx := context.Background()
	if err := Inspect(ctx, create("good.qcow2"), 1048576); err != nil {
		t.Fatalf("good disk: %v", err)
	}
	if err := Inspect(ctx, create("capacity.qcow2"), 2097152); err == nil {
		t.Fatal("other capacity accepted")
	}
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, make([]byte, 1048576), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Inspect(ctx, create("parent.qcow2", "-u", "-F", "raw", "-b", secret), 1048576); err == nil {
		t.Fatal("parent file accepted")
	}
	if err := Inspect(ctx, create("data.qcow2", "-o", "data_file="+secret+",data_file_raw=on"), 1048576); err == nil {
		t.Fatal("data file accepted")
	}
	raw := filepath.Join(dir, "raw")
	if err := os.WriteFile(raw, make([]byte, 1048576), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Inspect(ctx, raw, 1048576); err == nil {
		t.Fatal("raw file accepted")
	}
	broken := create("broken.qcow2")
	f, err := os.OpenFile(broken, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xff}, 4096), 65536); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := Inspect(ctx, broken, 1048576); err == nil {
		t.Fatal("broken disk accepted")
	}
}

// images lists the images kept.
func images(t *testing.T, s *Store) []string {
	t.Helper()
	return append(ownImages(t, s), listed(s.ImagesDir)...)
}

// ownImages lists the images the person froze, in their space.
func ownImages(t *testing.T, s *Store) []string {
	t.Helper()
	return listed(filepath.Join(s.Dir, imagesDir))
}

func listed(dir string) []string {
	list, _ := os.ReadDir(dir)
	names := []string{}
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

// One instance more of an islet shares its image, with its own disk, VM
// and name; the image goes with the last of them, not before; an islet
// added before the images has none to share.
func TestNewInstance(t *testing.T) {
	s, m := newStore(t)
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if got := images(t, s); len(got) != 1 || got[0] != r.Image {
		t.Fatalf("images %v", got)
	}
	other, err := s.NewInstance(context.Background(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if other.ID == r.ID || other.Name == r.Name || other.Image != r.Image || s.Paths(other.ID).Reference != s.Paths(r.ID).Reference {
		t.Fatalf("instance %+v of %+v", other, r)
	}
	if _, ok := m.defined[other.ID]; !ok || len(s.List()) != 2 {
		t.Fatal("instance not defined or not listed")
	}
	if err := s.Remove(context.Background(), r.ID); err != nil {
		t.Fatal(err)
	}
	if got := images(t, s); len(got) != 1 {
		t.Fatalf("image gone with an instance left: %v", got)
	}
	if err := s.Remove(context.Background(), other.ID); err != nil {
		t.Fatal(err)
	}
	// Common to the people: osixia-atoll-agent removes it, not the interface.
	if got := images(t, s); len(got) != 1 {
		t.Fatalf("common image removed here: %v", got)
	}
	// An islet of before, its reference in its directory.
	legacy, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Image = ""
	s.mu.Lock()
	s.records[0] = legacy
	s.mu.Unlock()
	if _, err := s.NewInstance(context.Background(), legacy.ID); !errors.Is(err, ErrNoImage) {
		t.Fatalf("got %v", err)
	}
}

// A copy freezes the state of the islet as an image over its own, from
// which the new islet starts, named after the other; the image under it
// stays as long as the frozen one does, both go with the last islet.
func TestCopy(t *testing.T) {
	s, m := newStore(t)
	var froze []string
	s.Freeze = freezeAsAgent(t, s, &froze)
	r, err := s.Import(context.Background(), bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := s.Copy(context.Background(), r.ID, nothing)
	if err != nil {
		t.Fatal(err)
	}
	if len(froze) != 1 || froze[0] != r.ID {
		t.Fatalf("froze %v", froze)
	}
	if copied.ID == r.ID || copied.Image == r.Image || copied.ImageName != r.Name || s.parentOf(copied.Image) != r.Image {
		t.Fatalf("copy %+v of %+v", copied, r)
	}
	if _, ok := m.defined[copied.ID]; !ok {
		t.Fatal("copy not defined")
	}
	// A copy that fails leaves no frozen image: osixia-atoll-agent discards it.
	var discarded []string
	s.DiscardFrozen = func(_ context.Context, id, print string) error { discarded = append(discarded, print); return nil }
	m.fail = errors.New("no VM")
	if _, err := s.Copy(context.Background(), r.ID, nothing); err == nil || len(discarded) != 1 {
		t.Fatalf("failed copy: %v, discarded %v", err, discarded)
	}
	m.fail = nil
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	freeze := s.Freeze
	s.Freeze = func(ctx context.Context, id string) (string, error) {
		print, err := freeze(ctx, id)
		cancel()
		return print, err
	}
	before := ownImages(t, s)
	s.DiscardFrozen = func(cleanup context.Context, id, print string) error {
		if cleanup.Err() != nil || id != r.ID || print == copied.Image {
			t.Fatal("invalid cleanup after cancellation")
		}
		return os.RemoveAll(s.imagePath(print))
	}
	if _, err := s.Copy(ctx, r.ID, nothing); !errors.Is(err, context.Canceled) {
		t.Fatalf("copy continued after cancellation: %v", err)
	}
	if got := ownImages(t, s); !slices.Equal(got, before) {
		t.Fatalf("images after cancellation: %v, want %v", got, before)
	}
}

// freezeAsAgent freezes an islet as osixia-atoll-agent does: an image of its state
// over its own, with the personal references, its print given.
func freezeAsAgent(t *testing.T, s *Store, froze *[]string) func(context.Context, string) (string, error) {
	return func(_ context.Context, id string) (string, error) {
		from, ok := s.find(id)
		if !ok {
			return "", ErrUnknown
		}
		*froze = append(*froze, id)
		sum := sha256.Sum256([]byte(fmt.Sprintf("state of %s, %d", id, len(*froze))))
		print := hex.EncodeToString(sum[:])
		dir := filepath.Join(s.Dir, "references", "images", print)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		for _, name := range []string{imageManifest, imageSignature} {
			if b, err := os.ReadFile(filepath.Join(s.imagePath(from.Image), name)); err == nil {
				os.WriteFile(filepath.Join(dir, name), b, 0o600)
			}
		}
		b, _ := json.Marshal(frozen{Parent: from.Image, From: from.Name})
		os.WriteFile(filepath.Join(dir, frozenFile), b, 0o600)
		return print, os.WriteFile(filepath.Join(dir, referenceFile), []byte("state"), 0o400)
	}
}

// An instance of the policy is made from the signed image here, never from
// a frozen one, under its instance name, asked of osixia-atoll-agent with it; the
// islets the person makes ask for none.
func TestInstanceOfImage(t *testing.T) {
	seed := bytes.Repeat([]byte{2}, ed25519.SeedSize)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	s, _ := newStore(t)
	s.Keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	var asked []string
	s.Reserve = func(_ context.Context, _, _ []byte, instance string) (string, error) {
		asked = append(asked, instance)
		return fmt.Sprintf("islet-%08d", len(asked)), nil
	}
	var froze []string
	s.Freeze = freezeAsAgent(t, s, &froze)
	ctx := context.Background()
	if _, err := s.InstanceOfImage(ctx, "osixia", "debian", As{Instance: "travail"}); !errors.Is(err, ErrNoImage) {
		t.Fatalf("without the image: %v", err)
	}
	m := testManifest()
	m.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "debian"}
	data := file(t, m, testDisk, func(raw []byte) []byte {
		id := isletfile.KeyID(public)
		return append(id[:], ed25519.Sign(private, append([]byte("osixia-atoll-islet-manifest-v1\x00"), raw...))...)
	})
	r, err := s.Import(ctx, bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := s.Copy(ctx, r.ID, nothing)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	// The signed image stays under the frozen one: made from it, never
	// from the frozen image, without downloading anything.
	if under, err := s.InstanceOfImage(ctx, "osixia", "debian", As{Instance: "travail"}); err != nil || under.Image != r.Image || under.Image == copied.Image {
		t.Fatalf("made from %+v, frozen %s: %v", under, copied.Image, err)
	}
	r, err = s.Import(ctx, bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	made, err := s.InstanceOfImage(ctx, "osixia", "debian", As{Instance: "travail", Name: "Travail"})
	if err != nil || made.Instance != "travail" || made.Name != "Travail" || made.Image != r.Image || made.ImageName != "Debian" {
		t.Fatalf("instance %+v, %v", made, err)
	}
	if again, err := s.NewInstance(ctx, made.ID); err != nil || again.Instance != "" {
		t.Fatalf("an instance more of travail keeps its name: %+v, %v", again, err)
	}
	// One more of the catalog: only at the version here, never from the
	// frozen image.
	if !s.HasRelease("osixia", "debian", "1") || s.HasRelease("osixia", "debian", "2") || s.HasRelease("osixia", "ubuntu", "1") {
		t.Fatal("release here")
	}
	if _, err := s.InstanceOfRelease(ctx, "osixia", "debian", "2", ""); !errors.Is(err, ErrNoImage) {
		t.Fatalf("another version: %v", err)
	}
	more, err := s.InstanceOfRelease(ctx, "osixia", "debian", "1", "")
	if err != nil || more.Image != r.Image || more.Instance != "" {
		t.Fatalf("one more: %+v, %v", more, err)
	}
	if want := []string{"", "", "travail", "", "travail", "", ""}; !slices.Equal(asked, want) {
		t.Fatalf("asked %q, want %q", asked, want)
	}
	// The tag the person chose goes to osixia-atoll-agent, which keeps it.
	reserve := s.Reserve
	var tag string
	s.ReserveSource = func(ctx context.Context, manifest, signature []byte, instance, t, _ string, _ *agentv1.SignedCatalog) (string, error) {
		tag = t
		return reserve(ctx, manifest, signature, instance)
	}
	if _, err := s.InstanceOfRelease(ctx, "osixia", "debian", "1", "13"); err != nil || tag != "13" {
		t.Fatalf("tag %q, %v", tag, err)
	}
}

// A reusable signed image is scoped to its architecture even when publisher,
// islet and version match. Duplication must retain the ARM execution model.
func TestARMImportAndInstance(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	s, _ := newStore(t)
	s.Keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	m := testManifest()
	m.Architecture = "arm64"
	m.Wishes.Graphics3D = true
	m.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "debian"}
	data := file(t, m, testDisk, func(raw []byte) []byte { return isletfile.Sign(raw, private) })
	r, err := s.Import(context.Background(), bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if r.Architecture != "arm64" || r.Graphics3D {
		t.Fatalf("record: %+v", r)
	}
	if s.HasRelease("osixia", "debian", m.Version, "amd64") || !s.HasRelease("osixia", "debian", m.Version, "arm64") {
		t.Fatal("architecture ignored in reusable image")
	}
	if _, err := s.InstanceOfRelease(context.Background(), "osixia", "debian", m.Version, "", "amd64"); !errors.Is(err, ErrNoImage) {
		t.Fatalf("native substitution: %v", err)
	}
	copied, err := s.NewInstance(context.Background(), r.ID)
	if err != nil || copied.Architecture != "arm64" || copied.Image != r.Image {
		t.Fatalf("instance: %+v: %v", copied, err)
	}
}

func TestRemovalRefusedKeepsRecord(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	s.Release = func(context.Context, string) error { return refused }
	if !errors.Is(s.Remove(ctx, r.ID), refused) || len(s.List()) != 1 || !exists(filepath.Join(s.Dir, r.ID)) || exists(filepath.Join(s.Dir, removing+r.ID)) {
		t.Fatal("lost record on refusal")
	}
}

// The directory leaves before the agent is asked, and an interrupted removal
// the agent has not agreed to brings the islet back rather than erasing it.
func TestRemovalBeforeReleaseIsResumed(t *testing.T) {
	s, m := newStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	dir, gone := filepath.Join(s.Dir, r.ID), filepath.Join(s.Dir, removing+r.ID)
	released := s.Release
	s.Release = func(ctx context.Context, id string) error {
		if exists(dir) || !exists(gone) {
			t.Error("released before the directory left")
		}
		return released(ctx, id)
	}
	if err := s.Remove(ctx, r.ID); err != nil || exists(gone) || len(s.List()) != 0 {
		t.Fatalf("removal: %v", err)
	}
	r, err = s.Import(ctx, bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	// Stopped between the renaming and the agent, which still keeps it.
	if err := os.Rename(dir, gone); err != nil {
		t.Fatal(err)
	}
	refused := &Store{Dir: s.Dir, Slots: s.Slots, Machines: m, Unverified: s.Unverified,
		Release: func(context.Context, string) error { return errors.New("refused") }}
	if err := refused.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !exists(dir) || exists(gone) || len(refused.List()) != 1 || refused.List()[0].ID != r.ID {
		t.Fatalf("islet not put back: %v", refused.List())
	}
	// Agreed this time: the removal goes on.
	if err := os.Rename(dir, gone); err != nil {
		t.Fatal(err)
	}
	fresh := &Store{Dir: s.Dir, Slots: s.Slots, Machines: m, Unverified: s.Unverified, Release: released}
	if err := fresh.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if exists(dir) || exists(gone) || len(fresh.List()) != 0 {
		t.Fatalf("removal not finished: %v", fresh.List())
	}
	if _, ok := m.defined[r.ID]; ok {
		t.Fatal("definition left")
	}
}

// An earlier removal was confirmed but its local directory survived. The
// agent can already give the same identifier to the next import.
func TestOldRemovalCannotReleaseNewIslet(t *testing.T) {
	s, m := newStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, testManifest(), testDisk, nil)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(s.Dir, removing+r.ID)
	if err := os.Mkdir(left, 0700); err != nil {
		t.Fatal(err)
	}
	s.Release = func(context.Context, string) error {
		t.Fatal("asked the agent to remove the new islet")
		return nil
	}
	// If the current record cannot be read, neither directory is disposable.
	path := filepath.Join(s.Dir, r.ID, recordFile)
	if err := os.Rename(path, path+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(ctx); err != nil || !exists(left) || !exists(path+".aside") {
		t.Fatalf("ambiguous removal: %v", err)
	}
	if err := os.Rename(path+".aside", path); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.defined[r.ID]; !ok || len(s.List()) != 1 || s.List()[0].ID != r.ID || exists(left) {
		t.Fatal("lost the new islet or kept the obsolete removal")
	}
}

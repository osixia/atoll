// Package islets keeps the islets imported on this computer (ARCHITECTURE.md
// 12.7): it takes an islet file, which is never trusted, checks it, and makes
// its disk available, or removes an islet with everything it holds.
//
// An islet is a directory named after its identifier, which this package
// chooses among fixed slots and never takes from the file: its description,
// its reference disk, read only, and the disk of the person on top of it. The
// directory appears at once, by a rename, as the last step: an import stopped
// at any point leaves only a preparation area, wiped at the next one.
package islets

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletarch"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/personal"
)

const (
	recordFile    = "islet.json"
	referenceFile = "reference.qcow2"
	diskFile      = "disk.qcow2"
	preparation   = ".import"
	removing      = ".removing-"

	// progressEvery bounds the reports of a long step.
	progressEvery = 250 * time.Millisecond
)

// The messages say what the person can do about it; the details go to the log.
var (
	ErrRefused    = errors.New("Ce fichier ne peut pas être ajouté. Il est peut-être abîmé, ou il ne vient pas d’une source fiable.")
	ErrUnverified = errors.New("Cet ordinateur n’accepte que les îlots vérifiés.")
	ErrDuplicate  = errors.New("Cet îlot est déjà sur cet ordinateur.")
	ErrFull       = errors.New("Cet ordinateur ne peut pas accueillir d’îlot de plus. Retirez-en un, puis réessayez.")
	ErrBusy       = errors.New("Un îlot est déjà en cours d’ajout.")
	ErrUnknown    = errors.New("Îlot inconnu.")
)

// Record describes an imported islet.
type Record struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Version      string `json:"version"`
	System       string `json:"system"`
	Architecture string `json:"architecture"`
	// Verified tells that a key we trust signed its file. Publisher and
	// PublisherIslet are empty otherwise.
	Verified       bool   `json:"verified"`
	Publisher      string `json:"publisher,omitempty"`
	PublisherIslet string `json:"publisherIslet,omitempty"`
	// KeyID identifies the key that signed its file (isletfile.SignerID):
	// revoked later, the islet loses Verified and its publisher (List).
	KeyID      string `json:"keyId,omitempty"`
	Capacity   int64  `json:"capacity"`
	MemoryMiB  int    `json:"memoryMiB"`
	CPUs       int    `json:"cpus"`
	Screens    int    `json:"screens"`
	Graphics3D bool   `json:"graphics3d"`
	Backups    bool   `json:"backups"`
	Ephemeral  bool   `json:"ephemeral"`
	// Parent is the print of the disk of the islet it is a layer over, empty
	// for an islet whole (parents.go); spelled base, as before.
	Parent string `json:"base,omitempty"`
	// Image is the print of the disk of its image, shared by its instances
	// (images.go); empty for an islet added before, whose reference is in
	// its own directory.
	Image string `json:"image,omitempty"`
	// ImageName is the name its image gives, the same for all its
	// instances, which each have their own Name.
	ImageName string `json:"imageName,omitempty"`
	// Instance is the name of the entry of the policy the islet was made for
	// (ARCHITECTURE.md 12.11), which osixia-atoll-agent keeps too; empty for one the
	// person made.
	Instance string `json:"instance,omitempty"`
	// UpdatePending persists a completed disk substitution awaiting the agent.
	UpdatePending bool `json:"updatePending,omitempty"`
	// AddedUnixNano is when the islet was made here: the islets are listed
	// in the order they were added, their identifiers being drawn at random
	// (ARCHITECTURE.md 12.10).
	AddedUnixNano int64 `json:"addedUnixNano,omitempty"`
}

// Paths are the disks of an islet.
type Paths struct{ Reference, Disk string }

// Machines defines the VMs of the islets. Define replaces any definition under
// the same identifier; osixia-atoll-agent removes it when it no longer trusts the
// islet (Release).
type Machines interface {
	Defined(ctx context.Context, id string) (bool, error)
	Define(ctx context.Context, r Record, p Paths) error
}

// Phase is the step of an import under way.
type Phase string

const (
	PhaseCopying  Phase = "copying"
	PhaseChecking Phase = "checking"
	PhaseFinish   Phase = "finishing"
	// PhaseDownloading is a download from a catalog, before the import.
	PhaseDownloading Phase = "downloading"
)

// Progress reports an import.
type Progress struct {
	Phase Phase `json:"phase"`
	Done  int64 `json:"done"`
	Total int64 `json:"total"`
}

// Store holds the islets of a directory.
type Store struct {
	sourceProof   *agentv1.SignedCatalog
	CommonKeys    func() []isletfile.Key
	ReserveSource func(context.Context, []byte, []byte, string, string, string, *agentv1.SignedCatalog) (string, error)
	KeepSource    func(context.Context, []byte, []byte, string, *agentv1.SignedCatalog, func(int64, int64)) error
	// Dir holds the islets of the person, and the images they froze.
	Dir string
	// ImagesDir holds the images common to the people of the computer
	// (agentipc.Images), read only here; Keep has
	// osixia-atoll-agent keep one, given the manifest and the signature of its
	// file and its disk prepared here, which it copies, kept only if it is
	// the one of the manifest (ARCHITECTURE.md 2.1).
	ImagesDir string
	Keep      func(ctx context.Context, manifest, signature []byte, disk string, progress func(done, total int64)) error
	// Slots are the fixed identifiers of the islets, without Reserve.
	Slots []string
	// Reserve has osixia-atoll-agent trust one islet more and gives its identifier,
	// which it chooses with its link; Release has it no longer trust one
	// (ARCHITECTURE.md 12.10), given the exact manifest and signature of its
	// file, which osixia-atoll-agent verifies itself, and the instance of the policy
	// it is made for, empty for none. Nil, the islets take the free Slots.
	Reserve func(ctx context.Context, manifest, signature []byte, instance string) (string, error)
	Release func(ctx context.Context, id string) error
	// Freeze has osixia-atoll-agent freeze an islet it pilots and gives the print
	// of the personal image it kept (ARCHITECTURE.md 12.11).
	Freeze func(ctx context.Context, id string) (string, error)
	// DiscardFrozen removes the frozen image of id a copy could not take.
	DiscardFrozen func(ctx context.Context, id, print string) error
	// SwitchVersion has osixia-atoll-agent put an islet it pilots on the new
	// version it prepared (ARCHITECTURE.md 11.2.1).
	SwitchVersion func(ctx context.Context, id string) error
	RevertVersion func(context.Context, string, string, string) error
	// ExportStage has osixia-atoll-agent prepare (or, prepare false, remove) the
	// current disk and firmware of an islet it pilots for an export;
	// Restore has it give a new islet it pilots the disk and firmware of
	// the current import, which it alone reads and checks (ARCHITECTURE.md 8.6).
	ExportStage  func(ctx context.Context, id, transfer string, prepare bool) error
	Restore      func(ctx context.Context, id string) error
	CommitUpdate func(ctx context.Context, id, version string) error
	// Keys gives the keys we trust, asked at each file: they change as
	// catalogs are trusted or no longer.
	Keys     func() []isletfile.Key
	Machines Machines
	// Unverified tells whether a file no key we trust signed is accepted.
	Unverified func() bool
	// RevokedKeys supplies the organisation's explicit revocations at each
	// new addition. Removing a catalog alone does not revoke a key.
	RevokedKeys func() []string
	// Revoked tells whether an installed islet is no longer verified: the
	// key that signed its file (Record.KeyID) revoked, or its publisher no
	// longer trusted, by Osixia or the policy (ARCHITECTURE.md 12.9); nil,
	// none.
	Revoked func(r Record) bool
	// CleanName makes a name from a file fit to show.
	CleanName func(string) string
	// NameTaken tells that another environment has a name: names identify
	// environments in the settings of devices, so that two never share one.
	NameTaken func(name string) bool
	// inspect replaces the inspection of a disk in tests.
	inspect func(ctx context.Context, path string, capacity int64) error
	// inspectLayer replaces the inspection of a layer in tests.
	inspectLayer func(ctx context.Context, path string, capacity int64, parent string) error
	// Hold has osixia-atoll-agent hold the room of an operation
	// (agentclient.Client.HoldRoom); nil, in tests, nothing is held.
	Hold func(ctx context.Context, own, common int64) (context.Context, *agentclient.RoomHold, error)

	importing sync.Mutex
	mu        sync.Mutex
	records   []Record
}

// DefaultDir is the directory of the islets of the person, in their space
// (ARCHITECTURE.md 2.1).
func DefaultDir() string { return filepath.Join(personal.Space(), "islets") }

// Paths returns the disks of the islet id.
func (s *Store) Paths(id string) Paths {
	s.mu.Lock()
	i := slices.IndexFunc(s.records, func(r Record) bool { return r.ID == id })
	r := Record{ID: id}
	if i >= 0 {
		r = s.records[i]
	}
	s.mu.Unlock()
	return s.pathsOf(r)
}

// pathsOf gives the disks of r: its own, over the reference of its image.
func (s *Store) pathsOf(r Record) Paths {
	reference := filepath.Join(s.Dir, r.ID, referenceFile)
	if r.Image != "" {
		reference = filepath.Join(s.imagePath(r.Image), referenceFile)
	}
	return Paths{Reference: reference, Disk: filepath.Join(s.Dir, r.ID, diskFile)}
}

// List returns the islets, in the order of their slots.
func (s *Store) List() []Record {
	s.mu.Lock()
	list := slices.Clone(s.records)
	s.mu.Unlock()
	// An islet whose key is revoked still works, but is no longer verified:
	// no publisher, so no update of it.
	for i, r := range list {
		if r.Verified && s.Revoked != nil && s.Revoked(r) {
			list[i].Verified, list[i].Publisher, list[i].PublisherIslet = false, "", ""
		}
	}
	return list
}

// Load reads the islets, finishes what an interrupted import or removal left,
// and defines the VM of an islet that has none.
func (s *Store) Load(ctx context.Context) error {
	s.importing.Lock()
	defer s.importing.Unlock()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(s.Dir, preparation)); err != nil {
		return err
	}
	var records []Record
	for _, id := range s.ids() {
		dir, left := filepath.Join(s.Dir, id), filepath.Join(s.Dir, removing+id)
		staleRemoval := false
		if exists(left) {
			// A confirmed removal can leave files behind after the agent
			// has reused the identifier. Never release the new instance.
			switch _, err := os.Lstat(dir); {
			case err == nil:
				staleRemoval = true
			case !errors.Is(err, os.ErrNotExist):
				log.Printf("islets: %s: %v", id, err)
				continue
			default:
				// Only erase the files once the agent agrees. A refusal
				// restores the islet so the person can try again.
				if err := s.releaseRemoved(ctx, id); err == nil {
					if err := os.RemoveAll(left); err != nil {
						log.Printf("islets: %s: %v", id, err)
					}
					continue
				} else {
					log.Printf("islets: %s: removal not finished: %v", id, err)
				}
				if err := os.Rename(left, dir); err != nil {
					log.Printf("islets: %s: %v", id, err)
					continue
				}
				syncDir(s.Dir)
			}
		}
		interruptedUpdate, err := s.finishUpdate(ctx, id)
		if err != nil {
			return fmt.Errorf("finishing update %s: %w", id, err)
		}
		r, err := readRecord(filepath.Join(dir, recordFile), id)
		if errors.Is(err, os.ErrNotExist) {
			// An import stopped before its last step: osixia-atoll-agent no longer
			// trusts it, its definition gone with it (Import).
			continue
		}
		if err != nil {
			log.Printf("islets: %s: %v", id, err)
			continue
		}
		if staleRemoval {
			if err := os.RemoveAll(left); err != nil {
				log.Printf("islets: %s: %v", id, err)
			}
		}
		if r.UpdatePending {
			if err := s.completeUpdate(ctx, &r); err != nil {
				log.Printf("islets: %s: update acknowledgement: %v", id, err)
			}
		}
		if defined, err := s.Machines.Defined(ctx, id); err == nil && (!defined || interruptedUpdate) {
			if err := s.Machines.Define(ctx, r, s.pathsOf(r)); err != nil {
				log.Printf("islets: %s: %v", id, err)
			}
		}
		records = append(records, r)
	}
	sortRecords(records)
	s.mu.Lock()
	s.records = records
	s.mu.Unlock()
	// An image an import left without instance, or the last instance gone.
	s.pruneImages()
	return nil
}

// Name is the name of the islet id of the islets in dir, as the person sees
// it; empty when it cannot be read.
func Name(dir, id string) string {
	if id == "" || id != filepath.Base(id) || strings.HasPrefix(id, ".") {
		return ""
	}
	r, err := readRecord(filepath.Join(dir, id, recordFile), id)
	if err != nil {
		return ""
	}
	return r.Name
}

func readRecord(path, id string) (Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, err
	}
	if r.ID != id {
		return Record{}, fmt.Errorf("record of %q in the directory of %q", r.ID, id)
	}
	return r, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Preview reads the description at the start of an islet file, for the person
// to decide, and tells whether a key we trust signed it.
func (s *Store) Preview(src io.Reader) (isletfile.Manifest, bool, error) {
	f, err := isletfile.Open(src, s.keys())
	if err != nil {
		log.Printf("islets: preview: %v", err)
		return isletfile.Manifest{}, false, ErrRefused
	}
	if err := s.checkRevocations(f.Manifest, f.Signature); err != nil {
		return isletfile.Manifest{}, false, err
	}
	if !f.Verified && !s.Unverified() {
		return isletfile.Manifest{}, false, ErrUnverified
	}
	return f.Manifest, f.Verified, nil
}

// Import adds the islet of the file src. It reports its progress and stops with
// ctx, leaving nothing.
func (s *Store) Import(ctx context.Context, src io.Reader, report func(Progress)) (Record, error) {
	return s.ImportExpected(ctx, src, nil, report)
}

// ImportExpected imports as Import a file that must be what expect accepts,
// given its manifest once its signature is checked, before anything is
// copied: what a catalog announced.
func (s *Store) ImportExpected(ctx context.Context, src io.Reader, expect func(isletfile.Manifest, bool) error, report func(Progress)) (Record, error) {
	return s.ImportAs(ctx, src, expect, As{}, report)
}

// As is the instance of the policy an islet is made for and the name it
// gives, both empty for one the person makes (ARCHITECTURE.md 12.11).
type As struct {
	Instance, Name string
	Catalog        *agentv1.SignedCatalog
	// ParentOnly keeps the image of the file for an islet over it, adding
	// no islet (ErrParentKept), as a docker pull of a layer keeps those
	// under it (ARCHITECTURE.md 12.9).
	ParentOnly bool
	// Tag is the tag of its catalog the islet follows, chosen by the
	// person, latest when empty (ARCHITECTURE.md 12.9, « Étiquettes »).
	Tag string
	// TagOf is the islet whose tag it follows without Tag: the one it is
	// one more of.
	TagOf string
}

// ImportAs imports as ImportExpected, the islet made for the instance as.
func (s *Store) ImportAs(ctx context.Context, src io.Reader, expect func(isletfile.Manifest, bool) error, as As, report func(Progress)) (Record, error) {
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	s.sourceProof = as.Catalog
	defer func() { s.sourceProof = nil }()
	prepared := filepath.Join(s.Dir, preparation)
	if err := os.RemoveAll(prepared); err != nil {
		return Record{}, err
	}
	if err := os.MkdirAll(prepared, 0o700); err != nil {
		return Record{}, err
	}
	// What follows either ends with the rename, or leaves nothing to keep.
	defer os.RemoveAll(prepared)

	f, err := isletfile.Open(src, s.keys())
	if err != nil {
		log.Printf("islets: import: %v", err)
		return Record{}, ErrRefused
	}
	m := f.Manifest
	if err := s.checkRevocations(m, f.Signature); err != nil {
		return Record{}, err
	}
	if !f.Verified && !s.Unverified() {
		return Record{}, ErrUnverified
	}
	if expect != nil {
		if err := expect(m, f.Verified); err != nil {
			log.Printf("islets: import: not what was announced: %v", err)
			return Record{}, ErrRefused
		}
	}
	// An image kept for the islets over it adds no islet; a layer needs
	// what it is over first.
	if as.ParentOnly {
		return Record{}, s.keepParent(ctx, f, prepared, report)
	}
	parent := ""
	if m.From != nil {
		if parent, ok := s.manifestOf(m.From.SHA256); !ok || parent.Architecture != m.Architecture || !s.HasParent(*m.From) {
			return Record{}, ErrNoParent{Parent: *m.From}
		}
		parent = m.From.SHA256
	}
	id, err := s.reserveFor(ctx, f.Raw, f.Signature, as)
	if err != nil {
		return Record{}, err
	}
	// Until the islet exists, the agent no longer trusts it on a failure.
	kept := false
	defer func() {
		if !kept {
			s.release(context.WithoutCancel(ctx), id)
		}
	}()
	name := m.Name
	if s.CleanName != nil {
		name = s.CleanName(name)
	}
	shown := name
	if as.Name != "" {
		shown = as.Name
	}
	r := record(id, m, f.Verified, s.uniqueName(shown))
	r.Instance = as.Instance
	if f.Verified {
		r.KeyID = isletfile.SignerID(f.Signature)
	}
	if m.From != nil {
		r.Parent = m.From.SHA256
	}
	// The image this computer already has serves again, its disk neither
	// copied nor read: one instance more of it (ARCHITECTURE.md 12.11).
	r.Image = m.Disk.SHA256
	r.ImageName = name
	published := false
	if !s.hasImage(r.Image) || s.KeepSource != nil && s.personalSource(m) && !exists(filepath.Join(s.Dir, "references", "images", r.Image, referenceFile)) {
		if err := s.importImage(ctx, f, parent, filepath.Join(prepared, imageDir), report, nil); err != nil {
			return Record{}, err
		}
		published = true
	}
	report(Progress{Phase: PhaseFinish, Done: m.Disk.Size, Total: m.Disk.Size})
	if err := s.makeInstance(ctx, r, m.Disk.Capacity, prepared); err != nil {
		// The image published for it alone goes with it.
		if published {
			s.pruneImages()
		}
		return Record{}, err
	}
	kept = true
	return r, nil
}

// importImage copies the disk of f into prepared, checks it, a layer over
// the base of print base naming it as its parent (isletfile.LayerParent),
// then publishes it at once under its print, with the
// manifest and the signature of f, by which osixia-atoll-agent verifies each
// instance of it. checked, when given, is called once it is kept, its disk
// read by osixia-atoll-agent then (Update), with no disk to read again. The caller
// holds s.importing.
func (s *Store) importImage(ctx context.Context, f *isletfile.File, base, prepared string, report func(Progress), checked func(disk string) error) (err error) {
	m := f.Manifest
	// The copy checked here, then the one osixia-atoll-agent keeps, which it
	// holds itself once this one is whole.
	kept := ctx
	var hold *agentclient.RoomHold
	if s.Hold != nil {
		own, common := m.Disk.Size, m.Disk.Size
		if s.personalSource(m) {
			own, common = 2*m.Disk.Size, 0
		}
		if ctx, hold, err = s.Hold(ctx, own, common); err != nil {
			return err
		}
		defer func() { err = hold.End(err) }()
	}
	if err := os.MkdirAll(prepared, 0o700); err != nil {
		return err
	}
	// Only the copy osixia-atoll-agent keeps stays: this one, of as many gigabytes,
	// would stay in the space of the person for nothing.
	defer os.RemoveAll(prepared)
	temporary := filepath.Join(prepared, referenceFile)
	if err := copyDisk(ctx, f.Disk(), temporary, m.Disk.Size, report); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("islets: copy: %v", err)
		return ErrRefused
	}
	if err := f.Finish(); err != nil {
		log.Printf("islets: import: %v", err)
		return ErrRefused
	}
	// The print of the bytes that will be used: those of the copy.
	sum, err := hashFile(ctx, temporary, m.Disk.Size, report)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if sum != m.Disk.SHA256 {
		log.Printf("islets: import: disk print %s, the manifest says %s", sum, m.Disk.SHA256)
		return ErrRefused
	}
	report(Progress{Phase: PhaseChecking, Done: m.Disk.Size, Total: m.Disk.Size})
	inspect := s.inspect
	if inspect == nil {
		inspect = Inspect
	}
	if base != "" {
		layer := s.inspectLayer
		if layer == nil {
			layer = InspectLayer
		}
		inspect = func(ctx context.Context, path string, capacity int64) error { return layer(ctx, path, capacity, base) }
	}
	if err := inspect(ctx, temporary, m.Disk.Capacity); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("islets: inspection: %v", err)
		return ErrRefused
	}
	_ = hold.End(nil)
	if err := s.keep(kept, f, temporary, report); err != nil {
		return err
	}
	// osixia-atoll-agent read its disk as it kept it: nothing to read again, a
	// copy of several gigabytes outlasting a request.
	if checked != nil {
		return checked("")
	}
	return nil
}

// keep has osixia-atoll-agent keep the disk of f, prepared at disk, with the images
// common to the people.
func (s *Store) keep(ctx context.Context, f *isletfile.File, disk string, report func(Progress)) error {
	if s.Keep == nil && s.KeepSource == nil {
		return errors.New("Ajouter un îlot n’est pas possible sans le service de l’ordinateur.")
	}
	progress := func(done, total int64) { report(Progress{Phase: PhaseFinish, Done: done, Total: total}) }
	keep := func() error {
		if s.KeepSource != nil {
			return s.KeepSource(ctx, f.Raw, f.Signature, disk, s.sourceProof, progress)
		}
		return s.Keep(ctx, f.Raw, f.Signature, disk, progress)
	}
	if err := keep(); err != nil {
		log.Printf("islets: image %s not kept: %v", f.Manifest.Disk.SHA256, err)
		return err
	}
	return nil
}

// makeInstance makes the islet r over its image, in prepared, which it
// renames at once to the directory of the islet: its own disk over the
// reference of the image, its record, its VM. The caller holds s.importing
// and removes prepared on a failure.
func (s *Store) makeInstance(ctx context.Context, r Record, capacity int64, prepared string) error {
	// Its disk is its account's, which osixia-atoll-agent makes (ARCHITECTURE.md 11.1).
	paths := s.pathsOf(r)
	if r.AddedUnixNano == 0 {
		r.AddedUnixNano = time.Now().UnixNano()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(prepared, recordFile), b); err != nil {
		return err
	}
	if err := s.Machines.Define(ctx, r, paths); err != nil {
		log.Printf("islets: define %s: %v", r.ID, err)
		return errors.New("Cet îlot n’a pas pu être préparé. Réessayez.")
	}
	// The islet exists from here on, all at once.
	if err := os.Rename(prepared, filepath.Join(s.Dir, r.ID)); err != nil {
		return err
	}
	syncDir(s.Dir)
	s.mu.Lock()
	s.records = append(s.records, r)
	sortRecords(s.records)
	s.mu.Unlock()
	return nil
}

// Remove deletes the islet id, its disks and its firmware state: the work in
// it is lost. The directory leaves before the agent is asked, so that an
// islet it no longer trusts is never read again as a normal one (Load goes
// on with the removal); it comes back if the agent refuses.
func (s *Store) Remove(ctx context.Context, id string) error {
	return s.remove(id, func() error { return s.releaseRemoved(ctx, id) })
}

// Forget is Remove for an islet osixia-atoll-agent erased by itself: nothing
// is asked of it.
func (s *Store) Forget(id string) error {
	return s.remove(id, func() error { return nil })
}

func (s *Store) remove(id string, release func() error) error {
	s.importing.Lock()
	defer s.importing.Unlock()
	s.mu.Lock()
	known := slices.ContainsFunc(s.records, func(r Record) bool { return r.ID == id })
	s.mu.Unlock()
	if !known {
		return ErrUnknown
	}
	dir, gone := filepath.Join(s.Dir, id), filepath.Join(s.Dir, removing+id)
	if err := os.Rename(dir, gone); err != nil {
		return err
	}
	syncDir(s.Dir)
	if err := release(); err != nil {
		if back := os.Rename(gone, dir); back != nil {
			// Load asks the agent again and puts it back if it still keeps it.
			log.Printf("islets: %s: not put back: %v", id, back)
		}
		syncDir(s.Dir)
		return err
	}
	s.mu.Lock()
	s.records = slices.DeleteFunc(s.records, func(r Record) bool { return r.ID == id })
	s.mu.Unlock()
	if err := os.RemoveAll(gone); err != nil {
		return err
	}
	s.pruneImages()
	return nil
}

func (s *Store) duplicate(f *isletfile.File) bool {
	if !f.Verified {
		return false
	}
	p := f.Manifest.Publisher
	s.mu.Lock()
	defer s.mu.Unlock()
	// One whose key is revoked is no longer this islet of the publisher: the
	// islet it publishes again, with a new key, may be added.
	return slices.ContainsFunc(s.records, func(r Record) bool {
		return r.Publisher == p.ID && r.PublisherIslet == p.Islet && !(s.Revoked != nil && s.Revoked(r))
	})
}

func (s *Store) freeSlot() (string, bool) {
	for _, id := range s.Slots {
		// A removal under way keeps its slot until it is finished.
		if !exists(filepath.Join(s.Dir, id)) && !exists(filepath.Join(s.Dir, removing+id)) {
			return id, true
		}
	}
	return "", false
}

// uniqueName returns name, followed by a number when another environment has
// it, within the length of a name.
func (s *Store) uniqueName(name string) string {
	if !s.nameTaken(name) {
		return name
	}
	runes := []rune(name)
	for i := 2; ; i++ {
		suffix := " " + strconv.Itoa(i)
		base := runes
		if max := 64 - len(suffix); len(base) > max {
			base = base[:max]
		}
		if candidate := string(base) + suffix; !s.nameTaken(candidate) {
			return candidate
		}
	}
}

func (s *Store) nameTaken(name string) bool {
	if s.NameTaken != nil && s.NameTaken(name) {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.records, func(r Record) bool { return strings.EqualFold(r.Name, name) })
}

func record(id string, m isletfile.Manifest, verified bool, name string) Record {
	r := Record{ID: id, Name: name, Description: m.Description, Version: m.Version, System: m.System, Architecture: m.Architecture, Verified: verified,
		Capacity: m.Disk.Capacity, MemoryMiB: m.Wishes.MemoryMiB, CPUs: m.Wishes.CPUs, Screens: m.Wishes.Screens,
		Graphics3D: m.Wishes.Graphics3D && m.Architecture == "amd64", Backups: m.Wishes.Backups, Ephemeral: m.Wishes.Ephemeral}
	if verified {
		r.Publisher, r.PublisherIslet = m.Publisher.ID, m.Publisher.Islet
	}
	return r
}

func copyDisk(ctx context.Context, from io.Reader, path string, size int64, report func(Progress)) (err error) {
	to, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := to.Close(); err == nil {
			err = cerr
		}
	}()
	progress := &reporter{ctx: ctx, phase: PhaseCopying, total: size, report: report}
	if _, err := io.CopyBuffer(struct{ io.Writer }{io.MultiWriter(to, progress)}, struct{ io.Reader }{from}, make([]byte, 1<<20)); err != nil {
		return err
	}
	return to.Sync()
}

func hashFile(ctx context.Context, path string, size int64, report func(Progress)) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	progress := &reporter{ctx: ctx, phase: PhaseChecking, total: size, report: report}
	if _, err := io.CopyBuffer(struct{ io.Writer }{io.MultiWriter(h, progress)}, struct{ io.Reader }{f}, make([]byte, 1<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// reporter counts the bytes of a step, reports them now and then, and ends the
// step when its context ends.
type reporter struct {
	ctx    context.Context
	phase  Phase
	done   int64
	total  int64
	last   time.Time
	report func(Progress)
}

func (r *reporter) Write(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	r.done += int64(len(p))
	if now := time.Now(); now.Sub(r.last) >= progressEvery {
		r.last = now
		r.report(Progress{Phase: r.phase, Done: r.done, Total: r.total})
	}
	return len(p), nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func syncDir(path string) {
	if d, err := os.Open(path); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// reserveFor gives the identifier of the next islet: chosen by osixia-atoll-agent
// with Reserve, from the exact manifest and signature of a file and the
// instance it is made for, and the tag it follows, otherwise a free slot.
func (s *Store) reserveFor(ctx context.Context, manifest, signature []byte, as As) (string, error) {
	instance := as.Instance
	if s.Reserve == nil && s.ReserveSource == nil {
		if id, ok := s.freeSlot(); ok {
			return id, nil
		}
		return "", ErrFull
	}
	var id string
	var err error
	if s.ReserveSource != nil {
		id, err = s.ReserveSource(ctx, manifest, signature, instance, as.Tag, as.TagOf, s.sourceProof)
	} else {
		id, err = s.Reserve(ctx, manifest, signature, instance)
	}
	if err != nil {
		log.Printf("islets: reserve: %v", err)
		return "", err
	}
	if !agentipc.ValidIsletID(id) {
		return "", errors.New("L’îlot n’a pas pu être ajouté.")
	}
	return id, nil
}

// releaseRemoved has osixia-atoll-agent no longer trust id, whose directory
// is being removed; nil once it no longer trusts it, already removed included.
func (s *Store) releaseRemoved(ctx context.Context, id string) error {
	if s.Release == nil {
		return nil
	}
	return s.Release(ctx, id)
}

// release has osixia-atoll-agent no longer trust id, an islet gone or never made.
func (s *Store) release(ctx context.Context, id string) {
	if s.Release == nil {
		return
	}
	if err := s.Release(ctx, id); err != nil {
		log.Printf("islets: release %s: %v", id, err)
	}
}

// ids reads the islets, including removals in progress; their order is
// that of their records (sortRecords).
// A store with a fixed allocation uses its configured slots.
func (s *Store) ids() []string {
	if s.Reserve == nil && len(s.Slots) != 0 {
		return s.Slots
	}
	entries, _ := os.ReadDir(s.Dir)
	var ids []string
	for _, e := range entries {
		id := strings.TrimPrefix(e.Name(), removing)
		if e.IsDir() && agentipc.ValidIsletID(id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// sortRecords puts the islets in the order they were added; those of
// before AddedUnixNano first, by identifier.
func sortRecords(records []Record) {
	slices.SortStableFunc(records, func(a, b Record) int {
		if c := cmp.Compare(a.AddedUnixNano, b.AddedUnixNano); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func (s *Store) keys() []isletfile.Key {
	if s.Keys == nil {
		return nil
	}
	return s.Keys()
}

func (r Record) Arch() string { return isletarch.Effective(r.Architecture) }

// Package backups stores local, disk-only restore points. The caller must
// keep the VM stopped for every mutation. Unchanged QCOW2 clusters are shared;
// firmware variables and the state of the TPM are copied alongside the point, as
// a disk encrypted by the guest opens only with the TPM of its time. No VM
// definition or host permissions are restored.
package backups

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/policy"
)

type Point struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created int64  `json:"created"`
	// Automatic marks a point made by itself, on closing (CreateAutomatic):
	// the oldest of them go by themselves, never those made by hand.
	Automatic bool `json:"automatic,omitempty"`
}

// BeforeRestore names the point kept to undo a restoration.
const BeforeRestore = "Avant restauration"

// LastUseful skips the state replaced by a restoration, which may be
// precisely the one that no longer works. Points are newest first.
func LastUseful(points []Point) int64 {
	for _, p := range points {
		if p.Name != BeforeRestore {
			return p.Created
		}
	}
	return 0
}

// MaxAutomatic bounds the automatic points kept for one disk, as the policy
// does.
const MaxAutomatic = policy.MaxAutomaticBackups

// Store is tied to one current disk and VM identity. It neither starts nor
// stops a VM. TPM is the directory of the state of its virtual TPM, if it has
// one. The prototype rejects configurations with extra disks.
type Store struct {
	Disk, NVRAM, TPM, Machine string
	command                   func(context.Context, ...string) (string, error)
}

// stamp identifies a file across restarts: FileSystem is the identity written
// in the file system itself, as the device number of the space of a person
// changes from one opening to the next.
type stamp struct {
	Path           string
	FileSystem     uint64
	Inode          uint64
	Size, Modified int64
}

type record struct {
	Version          int
	Point            Point
	Machine          string
	Disk             stamp
	Bases            []stamp
	NVRAM, NVRAMHash string
	TPM              string
	TPMHashes        map[string]string
}

type imageInfo struct {
	Format              string `json:"format"`
	VirtualSize         int64  `json:"virtual-size"`
	BackingFilename     string `json:"backing-filename"`
	FullBackingFilename string `json:"full-backing-filename"`
	BackingFormat       string `json:"backing-filename-format"`
	Snapshots           []struct {
		Name string `json:"name"`
	} `json:"snapshots"`
}

// maxChain bounds the files under a disk, as diskimage does.
const maxChain = 40

var validID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// tpmPermanent holds what a TPM keeps across starts, in the state of swtpm.
const tpmPermanent = "tpm2-00.permall"

func Label(label string) (string, error) {
	label = strings.TrimSpace(label)
	if !utf8.ValidString(label) || utf8.RuneCountInString(label) > 80 || strings.ContainsAny(label, "\x00\n\r") {
		return "", errors.New("Choisissez un nom de 80 caractères au plus, sur une seule ligne.")
	}
	return label, nil
}

func (s *Store) root() string {
	return filepath.Join(filepath.Dir(s.Disk), ".osixia-atoll-backups", filepath.Base(s.Disk))
}
func (s *Store) dir(id string) string { return filepath.Join(s.root(), id) }
func snapshot(id string) string       { return "osixia-atoll-backup-" + id }

// qemu runs qemu-img on the image at path, the last of args being alone(path):
// confined (diskimage), it sees this file alone, written only when edit, and
// no socket nor network.
func (s *Store) qemu(ctx context.Context, path string, edit bool, args ...string) (string, error) {
	if s.command != nil {
		return s.command(ctx, args...)
	}
	return runConfined(ctx, path, edit, args...)
}

// alone names the image at path to qemu-img as a local QCOW2 file without its
// parent: what its header names, written by the islet for its disk, is never
// opened, whether a file, a socket (nbd) or other options (json:).
func alone(path string) string {
	b, _ := json.Marshal(map[string]any{"driver": "qcow2", "backing": nil, "file": map[string]string{"driver": "file", "filename": path}})
	return "json:" + string(b)
}

func fileStamp(path string) (stamp, error) {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return stamp{}, err
	}
	f, err := os.Stat(path)
	if err != nil {
		return stamp{}, err
	}
	if !f.Mode().IsRegular() {
		return stamp{}, errors.New("fichier de disque invalide")
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	if !ok {
		return stamp{}, errors.New("identité du disque indisponible")
	}
	fs, err := fileSystem(path)
	if err != nil {
		return stamp{}, err
	}
	return stamp{path, fs, st.Ino, f.Size(), f.ModTime().UnixNano()}, nil
}

func sameDisk(a, b stamp) bool {
	return a.Path == b.Path && a.FileSystem == b.FileSystem && a.Inode == b.Inode
}

// List reads only our manifests, so it is safe while QEMU owns the disk.
func (s *Store) List() ([]Point, error) {
	points := []Point{}
	current, err := fileStamp(s.Disk)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(s.root())
	if errors.Is(err, os.ErrNotExist) {
		return points, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !validID.MatchString(entry.Name()) {
			continue
		}
		r, err := s.read(entry.Name())
		// A point interrupted before publication is not a completed backup.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if sameDisk(r.Disk, current) && r.Machine == s.Machine && r.NVRAM == s.NVRAM && r.TPM == s.TPM {
			points = append(points, r.Point)
		}
	}
	slices.SortFunc(points, func(a, b Point) int {
		if a.Created > b.Created {
			return -1
		}
		if a.Created < b.Created {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return points, nil
}

func (s *Store) read(id string) (record, error) {
	var r record
	if !validID.MatchString(id) {
		return r, errors.New("Sauvegarde inconnue.")
	}
	b, err := os.ReadFile(filepath.Join(s.dir(id), "point.json"))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if r.Version != 1 || r.Point.ID != id {
		return r, errors.New("Cette sauvegarde n’est pas reconnue.")
	}
	return r, nil
}

func (s *Store) inspect(ctx context.Context, path string) (imageInfo, error) {
	var info imageInfo
	out, err := s.qemu(ctx, path, false, "info", "--output=json", alone(path))
	if err != nil {
		return info, fmt.Errorf("lecture du disque : %w", err)
	}
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return info, err
	}
	return info, nil
}

// info reads the disk, then the files under it, each alone: the header of
// the disk is written by its islet, so a parent it names is only stamped and
// read if it is a QCOW2 file of this computer, by its absolute path, never a
// protocol (nbd, json:…).
func (s *Store) info(ctx context.Context) ([]imageInfo, []stamp, error) {
	disk, err := s.inspect(ctx, s.Disk)
	if err != nil {
		return nil, nil, err
	}
	if disk.Format != "qcow2" {
		return nil, nil, errors.New("Ce disque ne permet pas les sauvegardes locales.")
	}
	info, bases := []imageInfo{disk}, []stamp{}
	for image := disk; image.BackingFilename != ""; {
		if len(bases) == maxChain || image.BackingFormat != "qcow2" || !filepath.IsAbs(image.FullBackingFilename) {
			return nil, nil, errors.New("Ce disque ne permet pas les sauvegardes locales.")
		}
		st, err := fileStamp(image.FullBackingFilename)
		if err != nil {
			return nil, nil, err
		}
		if image, err = s.inspect(ctx, st.Path); err != nil {
			return nil, nil, err
		}
		info, bases = append(info, image), append(bases, st)
	}
	return info, bases, nil
}

func (s *Store) validate(ctx context.Context, id string) (record, error) {
	r, err := s.read(id)
	if err != nil {
		return r, err
	}
	current, err := fileStamp(s.Disk)
	if err != nil {
		return r, err
	}
	if !sameDisk(r.Disk, current) || r.Machine != s.Machine || r.NVRAM != s.NVRAM || r.TPM != s.TPM {
		return r, errors.New("Cette sauvegarde appartient à une ancienne installation.")
	}
	info, bases, err := s.info(ctx)
	if err != nil {
		return r, err
	}
	if !slices.Equal(r.Bases, bases) {
		return r, errors.New("Le disque d’origine a changé : cette sauvegarde ne peut pas être restaurée.")
	}
	if !slices.ContainsFunc(info[0].Snapshots, func(p struct {
		Name string `json:"name"`
	}) bool {
		return p.Name == snapshot(id)
	}) {
		return r, errors.New("Cette sauvegarde n’est plus présente sur le disque.")
	}
	if r.NVRAM != "" {
		b, err := firmware(filepath.Join(s.dir(id), "nvram"))
		if err != nil {
			return r, err
		}
		hash := sha256.Sum256(b)
		if hex.EncodeToString(hash[:]) != r.NVRAMHash {
			return r, errors.New("Cette sauvegarde est endommagée.")
		}
	}
	if r.TPM != "" {
		files, err := tpmFiles(filepath.Join(s.dir(id), "tpm"))
		if err != nil {
			return r, err
		}
		if !maps.Equal(tpmHashes(files), r.TPMHashes) {
			return r, errors.New("Cette sauvegarde est endommagée.")
		}
	}
	return r, nil
}

func firmware(path string) ([]byte, error) {
	f, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !f.Mode().IsRegular() || f.Size() > 64<<20 {
		return nil, errors.New("état du firmware invalide")
	}
	return os.ReadFile(path)
}

// tpmFiles reads the state of a stopped TPM: its files but the lock of swtpm and
// our temporary ones. A state without its permanent file was not saved: better
// no restore point than one that leaves a disk locked.
func tpmFiles(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if !entry.Type().IsRegular() || len(files) >= 16 {
			return nil, errors.New("état du TPM invalide")
		}
		b, err := firmware(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		files[entry.Name()] = b
	}
	if _, ok := files[tpmPermanent]; !ok {
		return nil, errors.New("état du TPM introuvable")
	}
	return files, nil
}

func tpmHashes(files map[string][]byte) map[string]string {
	hashes := make(map[string]string, len(files))
	for name, b := range files {
		hash := sha256.Sum256(b)
		hashes[name] = hex.EncodeToString(hash[:])
	}
	return hashes
}

func (s *Store) Create(ctx context.Context, label string) (Point, error) {
	return s.create(ctx, label, false)
}

// CreateAutomatic makes an automatic point, then deletes the oldest
// automatic ones beyond keep; the points made by hand stay, whatever their
// number (ARCHITECTURE.md 11.2.5).
func (s *Store) CreateAutomatic(ctx context.Context, keep int) (Point, error) {
	if keep < 1 || keep > MaxAutomatic {
		return Point{}, errors.New("nombre de sauvegardes automatiques invalide")
	}
	point, err := s.create(ctx, "Sauvegarde automatique", true)
	if err != nil {
		return point, err
	}
	points, err := s.List()
	if err != nil {
		return point, err
	}
	kept := 0
	for _, p := range points {
		if !p.Automatic {
			continue
		}
		if kept++; kept > keep {
			if err := s.Delete(ctx, p.ID); err != nil {
				return point, err
			}
		}
	}
	return point, nil
}

func (s *Store) create(ctx context.Context, label string, automatic bool) (Point, error) {
	var zero Point
	label, err := Label(label)
	if err != nil {
		return zero, err
	}
	if err := s.Recover(ctx); err != nil {
		return zero, err
	}
	points, err := s.List()
	if err != nil {
		return zero, err
	}
	if len(points) >= 64 {
		return zero, errors.New("Supprimez une ancienne sauvegarde avant d’en créer une autre.")
	}
	_, bases, err := s.info(ctx)
	if err != nil {
		return zero, err
	}
	disk, err := fileStamp(s.Disk)
	if err != nil {
		return zero, err
	}
	var space syscall.Statfs_t
	if err := syscall.Statfs(filepath.Dir(s.Disk), &space); err != nil {
		return zero, err
	}
	if space.Bavail*uint64(space.Bsize) < 128<<20 {
		return zero, errors.New("Il ne reste pas assez de place sur cet ordinateur pour créer une sauvegarde.")
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return zero, err
	}
	point := Point{ID: hex.EncodeToString(idBytes), Name: label, Created: time.Now().UnixMilli(), Automatic: automatic}
	if point.Name == "" {
		point.Name = "Sauvegarde"
	}
	if err := os.MkdirAll(s.root(), 0o700); err != nil {
		return zero, err
	}
	if err := os.Mkdir(s.dir(point.ID), 0o700); err != nil {
		return zero, err
	}
	completed := false
	defer func() {
		if !completed {
			_ = os.RemoveAll(s.dir(point.ID))
		}
	}()
	r := record{Version: 1, Point: point, Machine: s.Machine, Disk: disk, Bases: bases, NVRAM: s.NVRAM, TPM: s.TPM}
	if s.NVRAM != "" {
		b, err := firmware(s.NVRAM)
		if err != nil {
			return zero, err
		}
		hash := sha256.Sum256(b)
		r.NVRAMHash = hex.EncodeToString(hash[:])
		if err := atomicWrite(filepath.Join(s.dir(point.ID), "nvram"), b, 0o600); err != nil {
			return zero, err
		}
	}
	if s.TPM != "" {
		files, err := tpmFiles(s.TPM)
		if err != nil {
			return zero, err
		}
		r.TPMHashes = tpmHashes(files)
		copies := filepath.Join(s.dir(point.ID), "tpm")
		if err := os.Mkdir(copies, 0o700); err != nil {
			return zero, err
		}
		for name, b := range files {
			if err := atomicWrite(filepath.Join(copies, name), b, 0o600); err != nil {
				return zero, err
			}
		}
	}
	if _, err := s.qemu(ctx, s.Disk, true, "snapshot", "-c", snapshot(point.ID), alone(s.Disk)); err != nil {
		return zero, fmt.Errorf("création de la sauvegarde : %w", err)
	}
	if err := writeJSON(filepath.Join(s.dir(point.ID), "point.json"), r); err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = s.qemu(cleanup, s.Disk, true, "snapshot", "-d", snapshot(point.ID), alone(s.Disk))
		return zero, err
	}
	if err := syncDir(s.root()); err != nil {
		return zero, err
	}
	completed = true
	return point, nil
}

// Restore retains a visible point of the current state before changing it.
// The journal is durable before the first change; after interruption, Recover
// puts disk and firmware back together before the VM may start.
func (s *Store) Restore(ctx context.Context, id string) error {
	if err := s.Recover(ctx); err != nil {
		return err
	}
	if _, err := s.validate(ctx, id); err != nil {
		return err
	}
	if _, err := s.qemu(ctx, s.Disk, false, "check", "-q", alone(s.Disk)); err != nil {
		return fmt.Errorf("vérification du disque : %w", err)
	}
	before, err := s.Create(ctx, BeforeRestore)
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(s.root(), "restore.json"), before); err != nil {
		return err
	}
	if err := s.apply(ctx, id); err != nil {
		recovery, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if rollback := s.Recover(recovery); rollback != nil {
			return fmt.Errorf("Restauration interrompue. Gardez cet îlot fermé et réessayez. %w", errors.Join(err, rollback))
		}
		return fmt.Errorf("La restauration a échoué ; l’état précédent a été conservé : %w", err)
	}
	return s.clearJournal()
}

// DiscardResetPoints runs after the replacement is durable and before the
// old disk is moved. List matches its identity so a kept previous version
// retains its own firmware and snapshot metadata. A retry is idempotent.
func (s *Store) DiscardResetPoints() error {
	points, err := s.List()
	if err != nil {
		return err
	}
	for _, p := range points {
		if err := os.RemoveAll(s.dir(p.ID)); err != nil {
			return err
		}
	}
	if err := syncDir(s.root()); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ResetCapacity checks the stopped disk and its installed reference before
// the vault service replaces the disk and its firmware state together.
func (s *Store) ResetCapacity(ctx context.Context, reference string) (int64, error) {
	if err := s.Recover(ctx); err != nil {
		return 0, err
	}
	info, bases, err := s.info(ctx)
	if err != nil {
		return 0, err
	}
	original, err := fileStamp(reference)
	if err != nil {
		return 0, err
	}
	if len(info) < 2 || len(bases) < 1 || !sameDisk(original, bases[0]) ||
		info[1].Format != "qcow2" || info[0].VirtualSize <= 0 || info[0].VirtualSize != info[1].VirtualSize {
		return 0, errors.New("L’image d’origine de cet îlot n’est pas disponible ou ne correspond plus à son disque.")
	}
	if _, err := s.qemu(ctx, s.Disk, false, "check", "-q", alone(s.Disk)); err != nil {
		return 0, err
	}
	return info[0].VirtualSize, nil
}

func (s *Store) apply(ctx context.Context, id string) error {
	r, err := s.validate(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.qemu(ctx, s.Disk, true, "snapshot", "-a", snapshot(id), alone(s.Disk)); err != nil {
		return err
	}
	if r.NVRAM != "" {
		b, err := firmware(filepath.Join(s.dir(id), "nvram"))
		if err != nil {
			return err
		}
		current, err := os.Stat(s.NVRAM)
		if err != nil {
			return err
		}
		if err := atomicWrite(s.NVRAM, b, current.Mode().Perm()); err != nil {
			return err
		}
	}
	if r.TPM != "" {
		return s.applyTPM(id)
	}
	return nil
}

// applyTPM puts back the state of the TPM of a point, without the files it did
// not have. An interruption between two files is repaired by the journal.
func (s *Store) applyTPM(id string) error {
	files, err := tpmFiles(filepath.Join(s.dir(id), "tpm"))
	if err != nil {
		return err
	}
	for name, b := range files {
		if err := atomicWrite(filepath.Join(s.TPM, name), b, 0o600); err != nil {
			return err
		}
	}
	current, err := tpmFiles(s.TPM)
	if err != nil {
		return err
	}
	for name := range current {
		if _, ok := files[name]; !ok {
			if err := os.Remove(filepath.Join(s.TPM, name)); err != nil {
				return err
			}
		}
	}
	return syncDir(s.TPM)
}

func (s *Store) Recover(ctx context.Context) error {
	b, err := os.ReadFile(filepath.Join(s.root(), "restore.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var before Point
	if err := json.Unmarshal(b, &before); err != nil {
		return err
	}
	if err := s.apply(ctx, before.ID); err != nil {
		return err
	}
	return s.clearJournal()
}

func (s *Store) Pending() (bool, error) {
	_, err := os.Stat(filepath.Join(s.root(), "restore.json"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) clearJournal() error {
	if err := os.Remove(filepath.Join(s.root(), "restore.json")); err != nil {
		return err
	}
	return syncDir(s.root())
}

// Used estimates the space the points take, in bytes: the disk file but the
// clusters of its current state, plus the firmware copies and manifests.
// Points share their clusters, so they have no size of their own. It reads
// the disk without locking it, so it holds while QEMU owns the disk, as an
// estimate.
func (s *Store) Used(ctx context.Context) (int64, error) {
	out, err := s.qemu(ctx, s.Disk, false, "info", "--output=json", "-U", alone(s.Disk))
	if err != nil {
		return 0, fmt.Errorf("lecture du disque : %w", err)
	}
	var info struct {
		ActualSize int64 `json:"actual-size"`
	}
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return 0, err
	}
	out, err = s.qemu(ctx, s.Disk, false, "map", "--output=json", "-U", alone(s.Disk))
	if err != nil {
		return 0, fmt.Errorf("lecture du disque : %w", err)
	}
	var extents []struct {
		Length int64 `json:"length"`
		Depth  int   `json:"depth"`
		Data   bool  `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &extents); err != nil {
		return 0, err
	}
	// The clusters of the current state that the file holds itself: its
	// parent left out, those it does not hold are at depth 0 without data.
	var current int64
	for _, e := range extents {
		if e.Depth == 0 && e.Data {
			current += e.Length
		}
	}
	used := max(info.ActualSize-current, 0)
	err = filepath.WalkDir(s.root(), func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			f, err := d.Info()
			if err != nil {
				return err
			}
			used += f.Size()
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	return used, nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	if err := s.Recover(ctx); err != nil {
		return err
	}
	if _, err := s.validate(ctx, id); err != nil {
		return err
	}
	if _, err := s.qemu(ctx, s.Disk, true, "snapshot", "-d", snapshot(id), alone(s.Disk)); err != nil {
		return err
	}
	if err := os.RemoveAll(s.dir(id)); err != nil {
		return err
	}
	return syncDir(s.root())
}

func writeJSON(path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return atomicWrite(path, b, 0o600)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".osixia-atoll-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

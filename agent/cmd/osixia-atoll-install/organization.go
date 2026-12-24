package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
)

// An organization's ISO seals its organization file in a partition of its
// own, opened only by dm-verity against the root hash of the installation
// UKI's command line (ARCHITECTURE.md 6.0, « Installation depuis notre
// ISO »): a byte changed and it does not read, and the installation stops
// before writing anything.

const (
	orgVolume     = "osixia-atoll-organization"
	veritySetup   = "/usr/lib/systemd/systemd-veritysetup"
	byPartUUIDDir = "/dev/disk/by-partuuid"
)

// candidate is an organization file, checked, and as it came.
type candidate struct {
	*orgfile.File
	Raw []byte
	// Dir is the folder it was read in, which holds the export folder it
	// designates: the organization's partition, sealed, or the root of
	// its key, both mounted until the end of the installation.
	Dir    string
	Sealed bool
}

// read checks an organization file.
func readCandidate(path string) (*candidate, error) {
	raw, err := readBounded(path, orgfile.Max)
	if err != nil {
		return nil, err
	}
	f, err := orgfile.Accept(raw, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &candidate{File: f, Raw: raw, Dir: filepath.Dir(path)}, nil
}

// sealed is the organization's partition, opened, and its file, checked.
type sealed struct {
	Dir  string
	File *candidate
	stop func()
}

func (s *sealed) Close() {
	if s != nil {
		s.stop()
	}
}

// openSealed opens the organization's partition on the ISO's disk: nil on
// Osixia's ISO, whose place holds zeros.
func openSealed(ctx context.Context, cmdline, isoDisk string) (*sealed, error) {
	hash, err := installmedia.OrganizationHash(cmdline)
	if err != nil || hash == "" {
		return nil, err
	}
	dataUUID, verityUUID := installmedia.PartitionUUIDs(hash)
	data, err := isoPartition(dataUUID, isoDisk)
	if err != nil {
		return nil, err
	}
	tree, err := isoPartition(verityUUID, isoDisk)
	if err != nil {
		return nil, err
	}
	if err := runCmd(ctx, veritySetup, "attach", orgVolume, data, tree, hash); err != nil {
		return nil, fmt.Errorf("the organization's partition does not match the ISO: %w", err)
	}
	detach := func() { runCmd(context.Background(), veritySetup, "detach", orgVolume) }
	dir := filepath.Join(work, "organization")
	if err := mount(ctx, "/dev/mapper/"+orgVolume, dir, "erofs", "ro,nodev,nosuid,noexec"); err != nil {
		detach()
		return nil, err
	}
	s := &sealed{Dir: dir, stop: func() { unmount(dir); detach() }}
	if s.File, err = readCandidate(filepath.Join(dir, orgfile.Name)); err != nil {
		s.Close()
		return nil, fmt.Errorf("sealed organization file: %w", err)
	}
	s.File.Sealed = true
	return s, nil
}

// isoPartition is the partition of a UUID, refused elsewhere than on the
// ISO's disk.
func isoPartition(uuid, isoDisk string) (string, error) {
	dev, err := filepath.EvalSymlinks(filepath.Join(byPartUUIDDir, uuid))
	if err != nil {
		return "", fmt.Errorf("the organization's partition is missing: %w", err)
	}
	disk, err := diskOf(filepath.Base(dev))
	if err != nil {
		return "", err
	}
	if disk != isoDisk {
		return "", fmt.Errorf("the organization's partition %s is not on the ISO's disk", dev)
	}
	return dev, nil
}

// organizationFor is the organization file the installation follows: the
// one beside the ISO replaces the sealed one only if signed by a key that a
// CA the sealed one names certifies, and not older (orgfile.Continues);
// otherwise the installation stops before writing anything.
func organizationFor(sealed, beside *candidate) (*candidate, error) {
	switch {
	case beside == nil:
		return sealed, nil
	case sealed == nil:
		return beside, nil
	case beside.Continues(sealed.File):
		return beside, nil
	default:
		return nil, errors.New("the organization file beside the ISO is not signed by the organization the ISO seals, or is older than its own")
	}
}

// errSeveralFiles: two keys carry an organization file.
var errSeveralFiles = errors.New("several organization files")

// keyFilesystems are those of a key the installer reads.
var keyFilesystems = map[string]bool{"vfat": true, "exfat": true}

// besideFile looks for the organization file at the root of the keys
// plugged in, other than the ISO's, mounted read-only: nil without; two
// stop the installation rather than one be chosen.
func besideFile(ctx context.Context, sysBlock, isoDisk string, sources *catalogSources) (*candidate, error) {
	entries, err := os.ReadDir(sysBlock)
	if err != nil {
		return nil, err
	}
	var found []string
	var file *candidate
	for _, e := range entries {
		disk := e.Name()
		if disk == isoDisk || skipped(disk) {
			continue
		}
		if key, known := keyStatus(filepath.Join(sysBlock, disk)); !known || !key {
			continue
		}
		sequence := filepath.Join(sysBlock, disk, "diskseq")
		seq := readInt(sequence)
		for _, vol := range volumes(sysBlock, disk) {
			out, err := exec.CommandContext(ctx, "blkid", "-o", "value", "-s", "TYPE", "/dev/"+vol).Output()
			fstype := strings.TrimSpace(string(out))
			if err != nil || !keyFilesystems[fstype] {
				continue
			}
			dir := filepath.Join(work, "keys", vol)
			if err := mount(ctx, "/dev/"+vol, dir, fstype, "ro,nodev,nosuid,noexec"); err != nil {
				continue
			}
			c, err := readCandidate(filepath.Join(dir, orgfile.Name))
			before := len(sources.copies)
			if sources.scanErr == nil {
				sources.scanErr = sources.scan(dir)
			}
			// The key of the file stays mounted, for the export folder
			// beside it (keepOrganization).
			switch {
			case len(sources.copies) != before:
				sources.mounts = append(sources.mounts, dir)
				if sources.sequences == nil {
					sources.sequences = make(map[string]int64)
				}
				sources.sequences[sequence] = seq
			case err == nil:
				sources.mounts = append(sources.mounts, dir)
			default:
				unmount(dir)
				os.Remove(dir)
			}
			if sources.scanErr == nil {
				sources.scanErr = sources.present()
			}
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("organization file on /dev/%s: %w", vol, err)
			}
			found = append(found, "/dev/"+vol)
			file = c
		}
	}
	if len(found) > 1 {
		return nil, fmt.Errorf("%w (%s): leave one", errSeveralFiles, strings.Join(found, ", "))
	}
	return file, nil
}

// A disk that cannot be classified must not become an installation target.
func keyStatus(dir string) (key, known bool) {
	switch readInt(filepath.Join(dir, "removable")) {
	case 1:
		return true, true
	case 0:
		path, err := filepath.EvalSymlinks(dir)
		return strings.Contains(path, "/usb"), err == nil
	default:
		return false, false
	}
}

// volumes are the partitions of a disk, or the disk itself without.
func volumes(sysBlock, disk string) []string {
	entries, _ := os.ReadDir(filepath.Join(sysBlock, disk))
	var parts []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), disk) {
			parts = append(parts, e.Name())
		}
	}
	if len(parts) == 0 {
		return []string{disk}
	}
	return parts
}

// exportSource is the export folder the organization file followed
// designates, beside it: that of the ISO for the sealed file, that of its
// key for a file brought on a key (ARCHITECTURE.md 6.0, « Fichier
// d’organisation »). Its manifest has the print the file's signature
// covers, and each file it names is there, at its size, checked before
// anything is written; their content, as they are copied.
type exportSource struct {
	root     *os.Root
	manifest []byte
	bundle   *policybundle.Bundle
	parts    []policybundle.Part
	sealed   bool
}

var (
	// errExportMissing: the file designates an export folder, not beside it.
	errExportMissing = errors.New("the export folder the organization file designates is missing")
	// errExportOther: another folder than the one the file designates.
	errExportOther = errors.New("the export folder is not the one the organization file designates")
)

// exportOf checks the export folder the file org designates; nil when it
// designates none. The folder stays open until Close.
func exportOf(org *candidate) (*exportSource, error) {
	if org == nil || len(org.ExportManifest) == 0 {
		return nil, nil
	}
	dir := filepath.Join(org.Dir, installmedia.OrganizationExportDir)
	if st, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, errExportMissing
	} else if err != nil {
		return nil, err
	} else if !st.IsDir() {
		return nil, fmt.Errorf("%s: not a folder", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	e := &exportSource{root: root, sealed: org.Sealed}
	if err := e.check(org.ExportManifest); err != nil {
		root.Close()
		return nil, err
	}
	return e, nil
}

func (e *exportSource) check(print []byte) error {
	f, err := e.open(orgfile.ExportManifest)
	if errors.Is(err, fs.ErrNotExist) {
		return errExportMissing
	}
	if err != nil {
		return err
	}
	e.manifest, err = io.ReadAll(io.LimitReader(f, orgfile.MaxExportManifest+1))
	f.Close()
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(e.manifest); len(e.manifest) > orgfile.MaxExportManifest || !bytes.Equal(sum[:], print) {
		return errExportOther
	}
	if e.bundle, err = policybundle.Open(e.manifest, ""); err != nil {
		return err
	}
	if e.parts, err = e.bundle.Parts(); err != nil {
		return err
	}
	for _, p := range e.parts {
		st, err := e.root.Lstat(p.Name)
		if err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
		if !st.Mode().IsRegular() || st.Size() > p.Bound() || p.Kind >= policybundle.PartStream && st.Size() != p.Size {
			return fmt.Errorf("%s: not the file the export names", p.Name)
		}
	}
	return nil
}

// open opens a regular file of the folder, directly, never by a link.
func (e *exportSource) open(name string) (*os.File, error) {
	before, err := e.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	f, err := e.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(before, st) {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	return f, nil
}

// size is the most the copy of the folder takes (keep): its manifest and
// the files it names, each at its bound, whatever else is in the folder,
// which is never listed. Beyond an int64, the largest one.
func (e *exportSource) size() int64 {
	if e == nil {
		return 0
	}
	total := int64(len(e.manifest))
	for _, p := range e.parts {
		if p.Bound() > math.MaxInt64-total {
			return math.MaxInt64
		}
		total += p.Bound()
	}
	return total
}

func (e *exportSource) Close() {
	if e != nil {
		e.root.Close()
	}
}

// stagedExportPrefix begins the folder of the export while it is copied:
// the agent removes one an interruption left (organization_file.go).
const stagedExportPrefix = ".export-"

// keep copies the folder into dir, as installmedia.OrganizationExportDir:
// in a folder of its own first, each file checked as it is copied, put in
// its place only once all are, by one rename; nothing left otherwise.
// progress is told how far, in percent of the bytes, at each whole
// percent, then -1 at the end.
func (e *exportSource) keep(ctx context.Context, dir string, progress func(int)) (err error) {
	defer progress(-1)
	staged, err := os.MkdirTemp(dir, stagedExportPrefix)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(staged)
		}
	}()
	if err := writeSynced(filepath.Join(staged, orgfile.ExportManifest), func(w io.Writer) error {
		_, err := w.Write(e.manifest)
		return err
	}); err != nil {
		return err
	}
	count := policybundle.NewProgress(policybundle.PartsSize(e.parts), progress)
	for _, p := range e.parts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.copyPart(ctx, staged, p, count.Add); err != nil {
			return err
		}
	}
	if err := syncDir(staged); err != nil {
		return err
	}
	if err := os.Rename(staged, filepath.Join(dir, installmedia.OrganizationExportDir)); err != nil {
		return err
	}
	return syncDir(dir)
}

func (e *exportSource) copyPart(ctx context.Context, dir string, p policybundle.Part, counted func(int64)) error {
	src, err := e.open(p.Name)
	if err != nil {
		return fmt.Errorf("%s: %w", p.Name, err)
	}
	defer src.Close()
	if err := writeSynced(filepath.Join(dir, p.Name), func(w io.Writer) error {
		return e.bundle.CopyPart(p, contextReader{ctx, src}, w, counted)
	}); err != nil {
		return fmt.Errorf("%s: %w", p.Name, err)
	}
	return nil
}

// writeSynced makes a new file at path, written by write, then synced.
func writeSynced(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// contextReader stops reading once ctx is done.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// keepOrganization leaves in data, for the first start, the organization
// file followed and the export folder beside it (exportOf), copied whole
// and checked first: a kept file always has its folder. Catalogues are
// staged separately.
func keepOrganization(ctx context.Context, data string, org *candidate, export *exportSource, progress func(int)) error {
	dir := filepath.Join(data, installmedia.OrganizationDataDir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if export != nil {
		if err := export.keep(ctx, dir, progress); err != nil {
			return exportStop(export.sealed, err)
		}
	}
	return os.WriteFile(filepath.Join(dir, orgfile.Name), org.Raw, 0o600)
}

// exportStop says why the export folder is refused, and what to do: on the
// ISO, it is damaged; on a key, it is missing, another one or damaged.
func exportStop(sealed bool, err error) error {
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return stopped(installv1.StopKind_STOP_KIND_DISK, "Il manque de la place",
			"Les réglages de l’organisation ne tiennent pas sur le disque de cet ordinateur. Installez sur un disque plus grand.", err)
	case sealed:
		return stopped(installv1.StopKind_STOP_KIND_KEY, "La clé d’installation est abîmée",
			"Les réglages de l’organisation qu’elle contient ne se vérifient pas. Refaites la clé d’installation, puis recommencez.", err)
	case errors.Is(err, errExportMissing):
		return stopped(installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Il manque les réglages de l’organisation",
			"Les réglages qui vont avec le fichier d’organisation ne sont pas à côté de lui sur la clé USB. Demandez à votre organisation la clé qui les contient, puis recommencez.", err)
	case errors.Is(err, errExportOther):
		return stopped(installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Ces réglages ne vont pas avec ce fichier",
			"Les réglages à côté du fichier d’organisation sur la clé USB ne sont pas ceux qu’il désigne. Demandez à votre organisation la clé qui les contient, puis recommencez.", err)
	default:
		return stopped(installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Les réglages de l’organisation sont abîmés",
			"Une partie des réglages à côté du fichier d’organisation manque ou ne se vérifie pas. Laissez la clé USB branchée jusqu’à la fin. Si cela se reproduit, demandez à votre organisation une autre clé.", err)
	}
}

// readBounded reads a regular file of at most max bytes.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, nil
}

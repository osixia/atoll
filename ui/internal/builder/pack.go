package builder

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/islets"
)

// ErrEncrypted is a disk that Atoll could not start: its key stays in the TPM of
// this VM, which does not go into the file.
var ErrEncrypted = errors.New("Le disque de cet îlot est chiffré par BitLocker : ouvrez-le, désactivez le chiffrement de l’appareil dans ses paramètres, attendez la fin, éteignez-le, puis réessayez.")

// ErrNoGuestAgent asks the person: Atoll cannot talk to an islet without its service.
var ErrNoGuestAgent = errors.New("Le service Osixia Atoll n’a jamais répondu dans cet îlot. Ouvrez-le et lancez l’installation depuis son disque OSIXIA-ATOLL.")

var errNoRoom = errors.New("Il n’y a plus assez de place à cet endroit. Rien n’a été gardé : libérez de la place, ou choisissez un autre endroit.")

// PackOptions are the choices of a file. Key signs it for Publisher and Islet,
// who then name it; without a key, it is not verified, and names nobody.
type PackOptions struct {
	Out         string
	Description string
	Version     string
	// VersionFromDisk names the version after the print of the disk, as
	// an image of Docker by its digest: what a release builds.
	VersionFromDisk bool
	Key             ed25519.PrivateKey
	Publisher       string
	Islet           string
	// WithoutGuestAgent makes the file even though the service never answered.
	WithoutGuestAgent bool
}

// Phase is the step of a file being made.
type Phase string

const (
	PhaseChecking   Phase = "checking"
	PhaseCompacting Phase = "compacting"
	PhaseWriting    Phase = "writing"
)

// Progress reports a file being made, in percent.
type Progress struct {
	Phase   Phase   `json:"phase"`
	Percent float64 `json:"percent"`
}

// Pack makes the islet file of a VM that is off. Nothing is left of an
// interrupted attempt but what was there before.
func (s *Store) Pack(ctx context.Context, slug string, o PackOptions, report func(Progress)) (err error) {
	// What was measured beforehand may still run out, or something else may fill it.
	defer func() {
		if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
			err = errNoRoom
		}
	}()
	if report == nil {
		report = func(Progress) {}
	}
	p, err := s.Get(slug)
	if err != nil {
		return err
	}
	dir, _ := s.dir(slug)
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if !p.GuestAgentSeen && !o.WithoutGuestAgent {
		return ErrNoGuestAgent
	}
	if !strings.HasSuffix(strings.ToLower(o.Out), isletfile.Extension) {
		return fmt.Errorf("Le fichier doit finir par %s.", isletfile.Extension)
	}
	if o.Key != nil && (o.Publisher == "" || o.Islet == "") {
		return errors.New("Une signature demande un éditeur et un identifiant d’îlot.")
	}
	report(Progress{Phase: PhaseChecking})
	disk := filepath.Join(dir, diskFile)
	encrypted, err := bitLocker(ctx, disk)
	if err != nil {
		return fmt.Errorf("Le disque n’a pas pu être lu : %w", err)
	}
	if encrypted {
		return ErrEncrypted
	}
	folder := filepath.Dir(o.Out)
	// The compressed disk and the file are there together at the end: about the
	// size of the disk, which compresses to half.
	if free, short := tooLittle(folder, uint64(p.DiskBytes)); short {
		return fmt.Errorf("Il faut environ %s libres à cet endroit pour exporter cet îlot, et il en reste %s. Libérez de la place, ou choisissez un autre endroit.", gigabytes(uint64(p.DiskBytes)), gigabytes(free))
	}
	temporary, err := os.MkdirTemp(folder, ".osixia-atoll-islet-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	flat := filepath.Join(temporary, "disk.qcow2")
	// An islet over another is exported as a layer, its disk holding only
	// what differs from it (ARCHITECTURE.md 12.9).
	layer := p.Parent != nil
	var over []string
	if layer {
		over = []string{"-B", p.ParentDisk, "-F", "qcow2"}
	}
	if err := compact(ctx, disk, flat, report, over...); err != nil {
		return err
	}
	// A layer names its parent where Atoll keeps it, beside it, rather than
	// where it was built: kept as signed, never rewritten there.
	if layer {
		if out, err := exec.CommandContext(ctx, qemuImg, "rebase", "-q", "-u", "-f", "qcow2", "-F", "qcow2", "-b", isletfile.LayerParent(p.Parent.SHA256), flat).CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
		}
	}
	// The rules Atoll will apply, so that a bad disk shows here rather than there.
	info, err := capacity(ctx, flat)
	if err != nil {
		return err
	}
	inspect := islets.Inspect
	if layer {
		inspect = func(ctx context.Context, path string, capacity int64) error {
			return islets.InspectLayer(ctx, path, capacity, p.Parent.SHA256)
		}
	}
	if err := inspect(ctx, flat, info); err != nil {
		return fmt.Errorf("Le disque n’a pas la forme attendue : %w", err)
	}
	m := manifest(p, o)
	if layer {
		m.From = p.Parent
	}
	sum, size, err := hash(ctx, flat)
	if err != nil {
		return err
	}
	if size > isletfile.MaxDisk {
		return fmt.Errorf("Ce disque occupe %d Gio, plus que les %d Gio qu’un îlot peut occuper : videz-le, puis réessayez.", size>>30, isletfile.MaxDisk>>30)
	}
	m.Disk = isletfile.Disk{Size: size, Capacity: info, SHA256: sum}
	if o.VersionFromDisk {
		m.Version = DiskVersion(sum)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err := isletfile.ParseManifest(raw); err != nil {
		return fmt.Errorf("Cet îlot n’a pas pu être décrit : %w", err)
	}
	var signature []byte
	if o.Key != nil {
		signature = isletfile.Sign(raw, o.Key)
	}
	report(Progress{Phase: PhaseWriting})
	from, err := os.Open(flat)
	if err != nil {
		return err
	}
	defer from.Close()
	partial := filepath.Join(temporary, "islet.atoll")
	to, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer to.Close()
	writing := &counter{ctx: ctx, total: size, report: report}
	if err := isletfile.Write(io.MultiWriter(to, writing), raw, signature, from, size); err != nil {
		return err
	}
	if err := to.Sync(); err != nil {
		return err
	}
	return os.Rename(partial, o.Out)
}

// DiskVersion is the version named after the print of a disk, its first
// twelve characters, as the short identifier of an image of Docker.
func DiskVersion(sum string) string { return sum[:12] }

func manifest(p Project, o PackOptions) isletfile.Manifest {
	version := o.Version
	if version == "" {
		version = time.Now().UTC().Format("2006.01.02")
	}
	windows := p.System == "windows"
	m := isletfile.Manifest{Format: isletfile.Format, Name: p.Name, Description: o.Description, Version: version, System: p.System, Architecture: "amd64",
		Created: time.Now().UTC().Truncate(time.Second),
		Wishes:  isletfile.Wishes{MemoryMiB: p.MemoryMiB, CPUs: p.CPUs, Screens: p.Screens, Graphics3D: !windows, Backups: !p.Ephemeral, Ephemeral: p.Ephemeral, Limits: p.Limits}}
	if o.Key != nil {
		m.Publisher = &isletfile.Publisher{ID: o.Publisher, Islet: o.Islet}
	}
	return m
}

var progressPattern = regexp.MustCompile(`\(([0-9.]+)/100%\)`)

// compact flattens the disk, without snapshots, parent nor empty space;
// with over, "-B" and the disk of a base, only what differs from it.
func compact(ctx context.Context, disk, flat string, report func(Progress), over ...string) error {
	args := append([]string{"convert", "-c", "-p", "-f", "qcow2", "-O", "qcow2"}, over...)
	cmd := exec.CommandContext(ctx, qemuImg, append(args, disk, flat)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	scan := bufio.NewScanner(out)
	scan.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	for scan.Scan() {
		if match := progressPattern.FindSubmatch(scan.Bytes()); match != nil {
			if percent, err := strconv.ParseFloat(string(match[1]), 64); err == nil {
				report(Progress{Phase: PhaseCompacting, Percent: percent})
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// qemu-img says only text: the room left tells, before the
		// temporary file goes.
		if full(filepath.Dir(flat)) {
			log.Printf("pack: %v: %.300s", err, stderr.Bytes())
			return errNoRoom
		}
		return fmt.Errorf("Le disque n’a pas pu être préparé : %w: %.300s", err, stderr.Bytes())
	}
	return nil
}

// fullBelow is the room under which a write that failed there failed for
// want of room: qemu-img writes by clusters of 64 Kio.
const fullBelow = 16 << 20

// full tells whether the file system of path has no room left to write.
func full(path string) bool {
	free, ok := freeBytes(path)
	return ok && free < fullBelow
}

func capacity(ctx context.Context, disk string) (int64, error) {
	out, err := exec.CommandContext(ctx, qemuImg, "info", "--output=json", "-f", "qcow2", disk).Output()
	if err != nil {
		return 0, err
	}
	var info struct {
		Virtual int64 `json:"virtual-size"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return 0, err
	}
	return info.Virtual, nil
}

func hash(ctx context.Context, path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, readerContext{ctx, f})
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

type readerContext struct {
	ctx context.Context
	r   io.Reader
}

func (r readerContext) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// counter reports the bytes of a file being written and stops with its context.
type counter struct {
	ctx    context.Context
	done   int64
	total  int64
	last   time.Time
	report func(Progress)
}

func (c *counter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	c.done += int64(len(p))
	if now := time.Now(); now.Sub(c.last) > 250*time.Millisecond {
		c.last = now
		c.report(Progress{Phase: PhaseWriting, Percent: min(100, float64(c.done)/float64(c.total)*100)})
	}
	return len(p), nil
}

const sector = 512

// bitLocker tells whether a partition of the disk starts as a BitLocker volume,
// from its GPT, reading only what it needs through qemu-img. A disk it does not
// understand is not called encrypted: this only explains a failure in Atoll.
func bitLocker(ctx context.Context, disk string) (bool, error) {
	read := func(lba, count int64) ([]byte, error) { return readSectors(ctx, disk, lba, count) }
	return bitLockerIn(read)
}

// bitLockerIn looks for the BitLocker mark, at byte 3 of the first sector of a
// partition.
func bitLockerIn(read func(lba, count int64) ([]byte, error)) (bool, error) {
	header, err := read(1, 1)
	if err != nil {
		return false, err
	}
	if len(header) < 92 || string(header[:8]) != "EFI PART" {
		return false, nil
	}
	first := int64(binary.LittleEndian.Uint64(header[72:80]))
	number := int64(binary.LittleEndian.Uint32(header[80:84]))
	size := int64(binary.LittleEndian.Uint32(header[84:88]))
	if size < 128 || size > 1024 || number < 1 || number > 256 || first < 2 || first > 1<<40 {
		return false, nil
	}
	table, err := read(first, (number*size+sector-1)/sector)
	if err != nil {
		return false, err
	}
	for i := int64(0); i < number && (i+1)*size <= int64(len(table)); i++ {
		entry := table[i*size : (i+1)*size]
		start := int64(binary.LittleEndian.Uint64(entry[32:40]))
		if start == 0 || start < 0 {
			continue
		}
		boot, err := read(start, 1)
		if err != nil {
			return false, err
		}
		if len(boot) >= 11 && string(boot[3:11]) == "-FVE-FS-" {
			return true, nil
		}
	}
	return false, nil
}

func readSectors(ctx context.Context, disk string, lba, count int64) ([]byte, error) {
	temporary, err := os.CreateTemp("", "osixia-atoll-islet-")
	if err != nil {
		return nil, err
	}
	name := temporary.Name()
	temporary.Close()
	defer os.Remove(name)
	out, err := exec.CommandContext(ctx, qemuImg, "dd", "-f", "qcow2", "-O", "raw", "bs=512", "skip="+strconv.FormatInt(lba, 10), "count="+strconv.FormatInt(count, 10), "if="+disk, "of="+name).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%w: %.300s", err, out)
	}
	return os.ReadFile(name)
}

// Package builder creates islets autonomously or on the agent's dedicated
// network on an Atoll station (ARCHITECTURE.md 12.8). Atoll trusts nothing of
// what comes out of it. Its interface and its commands are both this code.
package builder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/osixia/atoll/contracts/isletfile"
)

const (
	stateFile = "islet.json"
	diskFile  = "disk.qcow2"
	varsFile  = "vars.fd"
	tpmDir    = "tpm"
	lockFile  = "lock"

	qemuSystem  = "/usr/bin/qemu-system-x86_64"
	qemuImg     = "/usr/bin/qemu-img"
	swtpm       = "/usr/bin/swtpm"
	genisoimage = "/usr/bin/genisoimage"

	maxScreens = 16
)

// The firmware of a Linux islet, and of a Windows one, with Secure Boot and the
// keys of Microsoft, as in the models of Atoll.
const (
	linuxCode   = "/usr/share/OVMF/OVMF_CODE_4M.fd"
	linuxVars   = "/usr/share/OVMF/OVMF_VARS_4M.fd"
	windowsCode = "/usr/share/OVMF/OVMF_CODE_4M.ms.fd"
	windowsVars = "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"
)

// The messages are for the person; details go in the error they wrap.
var (
	ErrOnAtoll = errors.New("La création protégée n’est pas disponible sur cet ordinateur. Le service Osixia Atoll doit être à jour et autoriser la création d’îlots.")
	ErrBusy    = errors.New("Cet îlot est déjà ouvert. Éteignez-le d’abord.")
	ErrUnknown = errors.New("Cet îlot n’existe pas.")
	ErrExists  = errors.New("Un îlot porte déjà ce nom.")
)

// Project is an islet being prepared.
type Project struct {
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	System    string `json:"system"`
	MemoryMiB int    `json:"memoryMiB"`
	CPUs      int    `json:"cpus"`
	Screens   int    `json:"screens"`
	// Ephemeral asks that the islet start afresh at each opening, without
	// backups (isletfile.Wishes).
	Ephemeral bool `json:"ephemeral,omitempty"`
	// Limits are what its file will forbid.
	isletfile.Limits
	// Install is the installation medium, and Drivers that of the Windows
	// drivers, until the installation is done.
	Install string `json:"install,omitempty"`
	Drivers string `json:"drivers,omitempty"`
	// GuestAgentSeen tells that the Osixia Atoll service answered in the VM.
	GuestAgentSeen bool `json:"guestAgentSeen"`
	// Parent is the islet its disk is a layer over (ARCHITECTURE.md 12.9),
	// and ParentDisk the disk of that islet kept here (parents.go); nil for a
	// disk whole.
	Parent     *isletfile.Parent `json:"parent,omitempty"`
	ParentDisk string            `json:"parentDisk,omitempty"`
	Created    time.Time         `json:"created"`
	// Running and DiskBytes are read, not kept.
	Running   bool  `json:"running"`
	DiskBytes int64 `json:"diskBytes"`
}

// Options are the choices of a new islet. Disk, instead of an empty disk of
// DiskGiB, starts from a copy of a disk prepared elsewhere.
type Options struct {
	Name    string `json:"name"`
	System  string `json:"system"`
	Install string `json:"install"`
	Drivers string `json:"drivers"`
	Disk    string `json:"disk"`
	// From is the file of an islet to start from, as a FROM of Docker
	// (ARCHITECTURE.md 12.9): the disk is a layer over it, exported as such.
	From      string `json:"from,omitempty"`
	DiskGiB   int    `json:"diskGiB"`
	MemoryMiB int    `json:"memoryMiB"`
	CPUs      int    `json:"cpus"`
	Screens   int    `json:"screens"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
	isletfile.Limits
	// fromKept tells that From is the folder of an image kept on this
	// computer, not a file (Build).
	fromKept bool
}

// Store holds the islets being prepared.
type Store struct {
	Dir string
	// Tools is the folder of osixia-atoll-guest-agent and osixia-atoll-guest-agent.exe.
	Tools string
	mu    sync.Mutex
}

// DefaultDir is the folder of the islets being prepared.
func DefaultDir() string {
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, _ := os.UserHomeDir()
		data = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(data, "osixia-atoll-islets")
}

// Missing is what this computer lacks to make islets: the packages to install, and
// the access to virtualisation.
type Missing struct {
	Packages []string `json:"packages"`
	// KVM is empty, "off" when the computer does not offer it, or "denied" when
	// this account may not use it.
	KVM string `json:"kvm"`
}

// Any tells that something is missing.
func (m Missing) Any() bool { return len(m.Packages) > 0 || m.KVM != "" }

// Check refuses an Atoll station without the agent's dedicated network, and
// lists what is missing to install. It never enables a standalone fallback.
func Check() (Missing, error) {
	missing := Missing{Packages: []string{}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := Network(ctx); err != nil {
		return missing, err
	}
	for _, need := range []struct{ path, name string }{
		{qemuSystem, "qemu-system-x86"}, {qemuImg, "qemu-utils"}, {swtpm, "swtpm"}, {genisoimage, "genisoimage"}, {linuxCode, "ovmf"},
	} {
		if _, err := os.Stat(need.path); err != nil {
			missing.Packages = append(missing.Packages, need.name)
		}
	}
	// The window of a VM comes in a package of its own on some systems.
	if _, err := os.Stat(qemuSystem); err == nil && !hasGTK() {
		missing.Packages = append(missing.Packages, "qemu-system-gui")
	}
	if file, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); errors.Is(err, os.ErrNotExist) {
		missing.KVM = "off"
	} else if err != nil {
		missing.KVM = "denied"
	} else {
		file.Close()
	}
	return missing, nil
}

// hasGTK asks QEMU whether it can show a window.
func hasGTK() bool {
	out, err := exec.Command(qemuSystem, "-display", "help").Output()
	return err == nil && slices.Contains(strings.Fields(string(out)), "gtk")
}

// The room a system needs to install on its disk, which only grows as it fills.
const (
	linuxRoom   = 20_000_000_000
	windowsRoom = 40_000_000_000
)

// CheckSpace says why this computer has too little room to install a system.
func (s *Store) CheckSpace(system string) error {
	need, label := uint64(linuxRoom), "Linux"
	if system == "windows" {
		need, label = windowsRoom, "Windows"
	}
	if free, short := tooLittle(s.Dir, need); short {
		return fmt.Errorf("Il faut au moins %s libres sur cet ordinateur pour installer %s, et il en reste %s. Libérez de la place, puis réessayez.", gigabytes(need), label, gigabytes(free))
	}
	return nil
}

// tooLittle says that fewer than need bytes are free where a path is or will be,
// and how many are. A failure to read it blocks nothing: writing will tell.
func tooLittle(path string, need uint64) (uint64, bool) {
	free, ok := freeBytes(path)
	return free, ok && free < need
}

// freeBytes reads the room left where a path is or will be.
func freeBytes(path string) (uint64, bool) {
	for {
		var st syscall.Statfs_t
		err := syscall.Statfs(path, &st)
		if err == nil {
			return st.Bavail * uint64(st.Bsize), true
		}
		parent := filepath.Dir(path)
		if !errors.Is(err, os.ErrNotExist) || parent == path {
			return 0, false
		}
		path = parent
	}
}

// gigabytes says a size as the file managers do.
func gigabytes(bytes uint64) string {
	return strings.Replace(fmt.Sprintf("%.1f Go", float64(bytes)/1e9), ".", ",", 1)
}

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// ligatures are the letters that keep no plain letter apart from their
// accent.
var ligatures = strings.NewReplacer("œ", "oe", "æ", "ae", "ß", "ss", "ø", "o", "ł", "l", "đ", "d")

// slugOf names the folder of an islet after its name.
func slugOf(name string) string {
	var b strings.Builder
	dash := false
	// The accents dropped, not the letters: « Été » is « ete », « Œuvre »
	// « oeuvre ».
	name = ligatures.Replace(norm.NFKD.String(strings.ToLower(name)))
	for _, r := range name {
		switch {
		case unicode.Is(unicode.Mn, r):
			continue
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() == 0 {
		return "ilot"
	}
	return b.String()
}

func (s *Store) dir(slug string) (string, error) {
	if !slugPattern.MatchString(slug) {
		return "", ErrUnknown
	}
	return filepath.Join(s.Dir, slug), nil
}

// List returns the islets being prepared, the most recent first.
func (s *Store) List() ([]Project, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Project{}, nil
	}
	if err != nil {
		return nil, err
	}
	projects := []Project{}
	for _, entry := range entries {
		if p, err := s.Get(entry.Name()); err == nil {
			projects = append(projects, p)
		}
	}
	slices.SortFunc(projects, func(a, b Project) int { return b.Created.Compare(a.Created) })
	return projects, nil
}

// Get returns an islet being prepared.
func (s *Store) Get(slug string) (Project, error) {
	dir, err := s.dir(slug)
	if err != nil {
		return Project{}, err
	}
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return Project{}, ErrUnknown
	}
	if err != nil {
		return Project{}, err
	}
	var p Project
	if err := json.Unmarshal(b, &p); err != nil {
		return Project{}, err
	}
	p.Slug = slug
	if unlock, err := lock(dir); err == nil {
		unlock()
	} else {
		p.Running = true
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(dir, diskFile), &st); err == nil {
		p.DiskBytes = st.Blocks * 512
	}
	return p, nil
}

func (s *Store) save(p Project) error {
	dir, err := s.dir(p.Slug)
	if err != nil {
		return err
	}
	p.Running, p.DiskBytes = false, 0
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, stateFile)
	temporary := path + ".new"
	if err := os.WriteFile(temporary, b, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// CheckName says why a new islet cannot take this name, before anything is
// chosen after it. New still refuses a name taken in the meantime.
func (s *Store) CheckName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 64 || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("Choisissez un nom de 64 caractères au plus.")
	}
	dir, err := s.dir(slugOf(name))
	if err != nil {
		return errors.New("Choisissez un autre nom.")
	}
	if _, err := os.Lstat(dir); err == nil {
		return ErrExists
	}
	return nil
}

// New creates an islet: its disk, its firmware and, for Windows, its TPM.
func (s *Store) New(ctx context.Context, o Options) (Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := Check(); err != nil {
		return Project{}, err
	}
	o.Name = strings.TrimSpace(o.Name)
	// Over an islet, its system is that of the islet, and no installation.
	var base *isletfile.Parent
	baseDisk := ""
	if o.From != "" {
		m, disk, err := s.useParent(ctx, isletSource{path: o.From, kept: o.fromKept})
		if err != nil {
			return Project{}, err
		}
		o.System, o.Disk, o.Install = m.System, "", ""
		base, baseDisk = &isletfile.Parent{Name: m.Name, Version: m.Version, SHA256: m.Disk.SHA256, Capacity: m.Disk.Capacity}, disk
	}
	if err := s.CheckName(o.Name); err != nil {
		return Project{}, err
	}
	switch {
	case o.System != "linux" && o.System != "windows":
		return Project{}, errors.New("Choisissez Linux ou Windows.")
	case o.Install == "" && o.Disk == "" && base == nil:
		return Project{}, errors.New("Choisissez le fichier d’installation.")
	}
	for _, medium := range []string{o.Install, o.Drivers, o.Disk} {
		if medium == "" {
			continue
		}
		if info, err := os.Stat(medium); err != nil || !info.Mode().IsRegular() {
			return Project{}, fmt.Errorf("Ce fichier n’est pas lisible : %s", medium)
		}
	}
	if o.Disk == "" && base == nil {
		if err := s.CheckSpace(o.System); err != nil {
			return Project{}, err
		}
	}
	defaults(&o)
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return Project{}, err
	}
	slug := slugOf(o.Name)
	dir, err := s.dir(slug)
	if err != nil {
		return Project{}, errors.New("Choisissez un autre nom.")
	}
	if err := os.Mkdir(dir, 0o700); errors.Is(err, os.ErrExist) {
		return Project{}, ErrExists
	} else if err != nil {
		return Project{}, err
	}
	created := false
	defer func() {
		if !created {
			_ = os.RemoveAll(dir)
		}
	}()
	disk := filepath.Join(dir, diskFile)
	var args []string
	switch {
	case base != nil:
		args = []string{"create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", baseDisk, disk, strconv.FormatInt(base.Capacity, 10)}
	case o.Disk != "":
		args = []string{"convert", "-f", "qcow2", "-O", "qcow2", o.Disk, disk}
	default:
		args = []string{"create", "-q", "-f", "qcow2", disk, strconv.Itoa(o.DiskGiB) + "G"}
	}
	if out, err := exec.CommandContext(ctx, qemuImg, args...).CombinedOutput(); err != nil {
		return Project{}, fmt.Errorf("Le disque n’a pas pu être préparé : %w: %.300s", err, out)
	}
	if err := os.Chmod(disk, 0o600); err != nil {
		return Project{}, err
	}
	vars, err := os.ReadFile(firmware(o.System).vars)
	if err != nil {
		return Project{}, fmt.Errorf("Le micrologiciel de la VM manque (paquet ovmf) : %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, varsFile), vars, 0o600); err != nil {
		return Project{}, err
	}
	p := Project{Slug: slug, Name: o.Name, System: o.System, MemoryMiB: o.MemoryMiB, CPUs: o.CPUs, Screens: o.Screens,
		Ephemeral: o.Ephemeral, Limits: o.Limits, Install: o.Install, Drivers: o.Drivers, Created: time.Now().UTC(), Parent: base, ParentDisk: baseDisk}
	if err := s.save(p); err != nil {
		return Project{}, err
	}
	created = true
	return p, nil
}

func defaults(o *Options) {
	if o.DiskGiB < 1 || o.DiskGiB > 512 {
		o.DiskGiB = 40
		if o.System == "windows" {
			o.DiskGiB = 64
		}
	}
	if o.MemoryMiB < 512 {
		o.MemoryMiB = 4096
		if o.System == "windows" {
			o.MemoryMiB = 6144
		}
	}
	if o.CPUs < 1 {
		o.CPUs = 4
	}
	if o.Screens < 1 || o.Screens > maxScreens {
		o.Screens = 2
	}
}

// Delete removes an islet being prepared and all it holds. Files made from it
// stay.
func (s *Store) Delete(slug string) error {
	dir, err := s.dir(slug)
	if err != nil {
		return err
	}
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.Get(slug); err != nil && !errors.Is(err, ErrBusy) {
		return err
	}
	return os.RemoveAll(dir)
}

// update changes the state of an islet, one change at a time: the window and an
// open VM both write it.
func (s *Store) update(slug string, change func(*Project)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.Get(slug)
	if err != nil {
		return err
	}
	change(&p)
	return s.save(p)
}

// lock holds an islet: a VM of it runs, or it is being packed. A lock of the
// system ends with the process, whatever happens to it.
func lock(dir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrUnknown
		}
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, ErrBusy
	}
	return func() { file.Close() }, nil
}

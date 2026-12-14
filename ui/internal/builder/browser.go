package builder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The browser of islet creation on an Atoll station (ARCHITECTURE.md 12.8):
// the image of the captive portal VM (scripts/vm.sh image portal), started
// afresh in its profile "creation" on the network of creation, under a
// disposable layer, in the window of osixia-atoll-viewer below a banner the
// host draws. Firefox downloads on a disk of the VM; once a file is
// complete, the VM writes its bytes on a raw disk, followed by a header of
// its size and name, and stops. This computer reads only that header,
// bounded, and gives the file the person downloaded, trusted no more than
// one chosen.

const (
	browserID     = "creation-browser"
	browserMemory = "2048"
	// browserWidth and browserHeight: the screen of the VM; the window adds
	// the banner.
	browserWidth, browserHeight = 1280, 800
	browserTimeout              = 3 * time.Hour
	// headerSize is the end of the file disk, where the VM writes the
	// header once the file is on the disk (osixia-atoll-export).
	headerSize  = 4096
	headerMagic = "osixia-atoll-file 1"
	// scratchSize holds the downloads of Firefox and their file system.
	scratchSize = downloadLimit + 1<<30
	varsEntry   = 4096
)

var (
	ErrNoBrowser     = errors.New("Le navigateur d’Atoll n’est pas installé sur cet ordinateur. Choisissez un fichier déjà téléchargé.")
	errPortalInUse   = errors.New("La page de connexion d’un réseau est ouverte : fermez-la, puis réessayez.")
	errBrowserTooBig = errors.New("Ce fichier est trop gros pour un fichier d’installation (plus de 16 Go).")
)

// imageLocked is the message of QEMU (block/file-posix.c) when another
// process holds the portal image, the captive portal VM open: its lock of
// the image, which this tool cannot take beside it.
var imageLocked = regexp.MustCompile(`Failed to get (shared )?"[a-z ]+" lock`)

// OnAtoll tells whether files come through the browser of creation.
func OnAtoll(ctx context.Context) bool {
	atoll, _, _ := Network(ctx)
	return atoll
}

// portalImage is the disk of the captive portal VM, once built.
func portalImage() (string, error) {
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, _ := os.UserHomeDir()
		data = filepath.Join(home, ".local", "share")
	}
	dir := filepath.Join(data, "osixia-atoll", "vm")
	disk := filepath.Join(dir, "portal.qcow2")
	if !regular(disk) {
		return "", ErrNoBrowser
	}
	if _, err := os.Stat(filepath.Join(dir, "portal.ready")); err != nil {
		return "", ErrNoBrowser
	}
	return disk, nil
}

func regular(name string) bool {
	info, err := os.Stat(name)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

// Browse opens the page at raw in the browser of creation, and returns the
// file the person downloaded there, empty when they closed it before.
// opened is called once the window shows.
func (s *Store) Browse(ctx context.Context, raw string, opened func()) (string, error) {
	u, err := CheckURL(raw)
	if err != nil {
		return "", err
	}
	vars, err := browserVars(strconv.FormatInt(time.Now().UnixNano(), 10), map[string]string{"profile": "creation", "start_url": u.String()})
	if err != nil {
		return "", errors.New("Cette adresse est trop longue.")
	}
	base, err := portalImage()
	if err != nil {
		return "", err
	}
	viewer, err := exec.LookPath("osixia-atoll-viewer")
	if err != nil {
		log.Printf("browser: %v", err)
		return "", ErrNoBrowser
	}
	tap, release, err := creationNetwork(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	if tap == "" {
		return "", errors.New("Le navigateur d’Atoll ne sert que sur un poste Atoll.")
	}
	folder := filepath.Join(s.Dir, downloadsDir)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(folder, ".browser-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	overlay, scratch, file := filepath.Join(work, "system.qcow2"), filepath.Join(work, "downloads.raw"), filepath.Join(work, "file.raw")
	if out, err := exec.CommandContext(ctx, qemuImg, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, overlay).CombinedOutput(); err != nil {
		log.Printf("browser: qemu-img: %v: %s", err, out)
		return "", ErrNoBrowser
	}
	for _, d := range []struct {
		name string
		size int64
	}{{scratch, scratchSize}, {file, downloadLimit + headerSize}} {
		if err := sparse(d.name, d.size); err != nil {
			return "", err
		}
	}
	run, err := runtimeDir(".browser")
	if err != nil {
		return "", err
	}
	socket, varsPath := filepath.Join(run, "spice.sock"), filepath.Join(run, "vars")
	_ = os.Remove(socket)
	defer os.Remove(socket)
	if err := os.WriteFile(varsPath, vars, 0o600); err != nil {
		return "", err
	}
	var stderr bytes.Buffer
	vm := exec.Command(qemuSystem, browserArguments(overlay, scratch, file, varsPath, socket, filepath.Join(run, "console.log"), tap)...)
	vm.Stderr = &stderr
	vm.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	if err := vm.Start(); err != nil {
		return "", fmt.Errorf("Le navigateur n’a pas pu démarrer : %w", err)
	}
	stopped := make(chan struct{})
	go func() { _ = vm.Wait(); close(stopped) }()
	defer func() { _ = vm.Process.Kill(); <-stopped }()
	window := exec.Command(viewer, "--uri", "spice+unix://"+socket, "--id", browserID, "--environment", "Navigateur",
		"--banner", browserBanner(u.Hostname()), "--title", "Osixia Atoll · Navigateur",
		"--width", strconv.Itoa(browserWidth), "--height", strconv.Itoa(browserHeight+40))
	window.Stdout, window.Stderr = os.Stderr, os.Stderr
	window.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := window.Start(); err != nil {
		return "", fmt.Errorf("Le navigateur n’a pas pu s’afficher : %w", err)
	}
	closed := make(chan struct{})
	go func() { _ = window.Wait(); close(closed) }()
	defer func() { _ = window.Process.Kill(); <-closed }()
	opened()
	byPerson := false
	timeout := time.NewTimer(browserTimeout)
	defer timeout.Stop()
	select {
	case <-ctx.Done():
		return "", ErrCanceled
	case <-timeout.C:
		return "", errors.New("Le navigateur est resté ouvert trop longtemps : il a été fermé.")
	case <-closed:
		// Closed by the person: a file already given is kept.
		byPerson = true
	case <-stopped:
		if imageLocked.Match(stderr.Bytes()) {
			log.Printf("browser: %s", stderr.String())
			return "", errPortalInUse
		}
	}
	_ = vm.Process.Kill()
	<-stopped
	size, name, err := readHeader(file)
	if err != nil {
		return "", err
	}
	if size == 0 {
		if byPerson {
			return "", nil
		}
		log.Printf("browser: stopped without a file: %s", stderr.String())
		return "", errors.New("Le navigateur s’est arrêté sans fichier. Réessayez.")
	}
	if err := os.Truncate(file, int64(size)); err != nil {
		return "", err
	}
	return publish(file, folder, fileName(name))
}

// sparse makes an empty file of size bytes that takes no room.
func sparse(name string, size int64) error {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = f.Truncate(size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// readHeader reads the header the VM wrote after the file: its size and
// name, nothing when it wrote none. Everything is bounded: the VM is not
// trusted.
func readHeader(file string) (uint64, string, error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	buf := make([]byte, headerSize)
	if _, err := f.ReadAt(buf, downloadLimit); err != nil {
		return 0, "", err
	}
	return parseHeader(buf)
}

func parseHeader(buf []byte) (uint64, string, error) {
	text, _, _ := bytes.Cut(buf, []byte{0})
	if len(text) == 0 {
		return 0, "", nil
	}
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	bad := errors.New("Le fichier téléchargé n’a pas pu être repris. Réessayez.")
	if len(lines) == 0 || lines[0] != headerMagic {
		return 0, "", bad
	}
	var size uint64
	name, seen := "", map[string]bool{}
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, "=")
		if !ok || seen[key] {
			return 0, "", bad
		}
		seen[key] = true
		switch key {
		case "size":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || n == 0 || n > downloadLimit {
				return 0, "", bad
			}
			size = n
		case "name":
			if len(value) > 255 {
				return 0, "", bad
			}
			name = value
		case "error":
			if value == "too-big" {
				return 0, "", errBrowserTooBig
			}
			return 0, "", bad
		default:
			return 0, "", bad
		}
	}
	if size == 0 {
		return 0, "", bad
	}
	return size, name, nil
}

// browserVars is the fw_cfg entry of an opening, as the interface writes
// it for the portal (environments.opening): a number of its own, the
// variables in order, then new lines up to the fixed size of the entry.
func browserVars(number string, vars map[string]string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(number + "\n")
	for _, name := range []string{"profile", "start_url"} {
		value := vars[name]
		if strings.ContainsAny(value, "\n\x00") {
			return nil, errors.New("invalid variable")
		}
		b.WriteString(name + "=" + value + "\n")
	}
	if b.Len() > varsEntry {
		return nil, errors.New("variables too long")
	}
	b.Write(bytes.Repeat([]byte("\n"), varsEntry-b.Len()))
	return b.Bytes(), nil
}

// browserBanner is the warning above the page: it names the site, and says
// what to do.
func browserBanner(host string) string {
	return "Page de « " + host + " » — elle vient de ce site, pas d’Osixia Atoll. Téléchargez-y le fichier d’installation : cette fenêtre se fermera toute seule."
}

// browserArguments gives the command of QEMU: the system of the portal
// under its disposable layer, the disk of the downloads and that of the
// file, the network of creation, a screen shown through SPICE without
// clipboard nor file transfer, a keyboard and a tablet; no sound, USB,
// shared folder nor guest channel.
func browserArguments(system, scratch, file, vars, socket, console, tap string) []string {
	return []string{
		"-name", "Osixia Atoll · navigateur",
		"-machine", "q35,accel=kvm",
		"-cpu", "host,vmx=off,svm=off",
		"-m", browserMemory, "-smp", "2",
		"-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
		"-fw_cfg", "name=opt/net.osixia.atoll/vars,file=" + escapeOption(vars),
		"-drive", "if=none,id=system,format=qcow2,cache=writeback,discard=unmap,file=" + escapeOption(system),
		"-device", "virtio-blk-pci,drive=system,bootindex=1",
		"-drive", "if=none,id=downloads,format=raw,cache=writeback,discard=unmap,file=" + escapeOption(scratch),
		"-device", "virtio-blk-pci,drive=downloads,serial=osixia-atoll-scratch",
		"-drive", "if=none,id=file,format=raw,cache=writeback,file=" + escapeOption(file),
		"-device", "virtio-blk-pci,drive=file,serial=osixia-atoll-file",
		"-nic", "tap,model=virtio-net-pci,ifname=" + tap + ",script=no,downscript=no",
		"-device", "virtio-vga,max_outputs=1,xres=" + strconv.Itoa(browserWidth) + ",yres=" + strconv.Itoa(browserHeight),
		"-spice", "unix=on,addr=" + escapeOption(socket) + ",disable-ticketing=on,image-compression=off,disable-copy-paste=on,disable-agent-file-xfer=on",
		"-device", "virtio-keyboard-pci", "-device", "virtio-tablet-pci",
		"-object", "rng-random,id=rng,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng",
		"-serial", "file:" + escapeOption(console),
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,resourcecontrol=deny,spawn=deny",
	}
}

// Package vminit starts the agents of the system VMs (ARCHITECTURE.md
// 11.6), each the init of its VM: the kernel file systems,
// the modules of the image, the loopback interface, and the virtio-serial
// port to osixia-atoll-agent. If the agent stops, the kernel panics, the VM ends and
// osixia-atoll-agent starts it again.
package vminit

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// modules lists, in load order, the module files of the image
// (scripts/sysvm-image.sh).
const modules = "/lib/modules"

// Start prepares the VM for its agent, whose logs carry their date and prefix,
// and returns the kernel release it runs.
func Start(prefix string) string {
	// Dated by the clock of the VM, that of the computer (SetClock), in UTC.
	log.SetFlags(log.LstdFlags | log.LUTC | log.Lmsgprefix)
	log.SetPrefix(prefix)
	if os.Getpid() != 1 {
		if name, ok := moduleRequest(os.Args[1:]); ok {
			tellModuleRequest(name)
			os.Exit(1)
		}
		log.Fatal("runs as the init of its system VM only")
	}
	for _, m := range []struct{ fs, dir string }{{"proc", "/proc"}, {"sysfs", "/sys"}, {"devtmpfs", "/dev"}} {
		if err := syscall.Mount(m.fs, m.dir, m.fs, syscall.MS_NOSUID|syscall.MS_NOEXEC, ""); err != nil {
			log.Fatalf("mount %s: %v", m.dir, err)
		}
	}
	watchModuleRequests()
	loadModules()
	loadCards()
	// No module loads after those of the image, even in a VM taken over by a
	// device or a packet (ARCHITECTURE.md 11.6). Their files then only take
	// memory.
	if err := os.WriteFile("/proc/sys/kernel/modules_disabled", []byte("1"), 0); err != nil {
		log.Fatalf("protection: cannot disable module loading: %v", err)
	} else if err := os.RemoveAll(modules); err != nil {
		log.Printf("modules: %v", err)
	}
	if err := protectInit(); err != nil {
		log.Fatalf("protection: %v", err)
	}
	dateConsole()
	logMemory()
	if err := loopbackUp(); err != nil {
		log.Printf("loopback: %v", err)
	}
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(kernel))
}

// loadModules loads the modules of the image in the order of its list; one
// that fails is reported and skipped.
func loadModules() {
	list, err := os.ReadFile(filepath.Join(modules, "load"))
	if err != nil {
		log.Printf("modules: %v", err)
		return
	}
	for _, name := range strings.Fields(string(list)) {
		if err := load(filepath.Join(modules, name)); err != nil {
			log.Printf("module %s: %v", name, err)
		}
	}
}

// moduleCompressed is MODULE_INIT_COMPRESSED_FILE: the kernel decompresses
// the module itself.
const moduleCompressed = 4

func load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	flags := 0
	if strings.HasSuffix(path, ".zst") || strings.HasSuffix(path, ".xz") || strings.HasSuffix(path, ".gz") {
		flags = moduleCompressed
	}
	params := []byte{0}
	_, _, errno := syscall.Syscall(sysFinitModule, f.Fd(), uintptr(unsafe.Pointer(&params[0])), uintptr(flags))
	if errno != 0 && errno != syscall.EEXIST {
		return errno
	}
	return nil
}

// loopbackUp brings up the loopback interface.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// OpenPort opens the virtio-serial port name: without udev,
// /dev/virtio-ports has no links, only /dev/vportNpM.
func OpenPort(name string) (*os.File, error) {
	names, _ := filepath.Glob("/sys/class/virtio-ports/*/name")
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err == nil && strings.TrimSpace(string(b)) == name {
			return os.OpenFile(filepath.Join("/dev", filepath.Base(filepath.Dir(n))), os.O_RDWR, 0)
		}
	}
	return nil, errors.New("port " + name + " not found")
}

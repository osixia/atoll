package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/vminit"
	"golang.org/x/sys/unix"
)

// The disk of the VM (scripts/build-portalvm.sh): an EROFS of Firefox, cage
// and what they need, followed by its dm-verity hash tree, whose root hash
// is in the initramfs, itself checked by osixia-atoll-agent before the start.
const (
	systemSerial = "atoll-system"
	systemVerity = "/etc/system.verity"
	systemRoot   = "/system"
)

// What the VM writes, in its memory. The links of the disk toward them are
// made by scripts/build-portalvm.sh.
const (
	resolvConf   = "/run/osixia-atoll/resolv.conf"
	machineID    = "/run/osixia-atoll/machine-id"
	policiesFile = "/run/osixia-atoll/policies.json"
	runtimeDir   = "/run/browser"
	homeDir      = "/home/browser"
	udevData     = "/run/udev/data"
	downloadsDir = "/downloads"
)

// findDisk gives the disk whose serial QEMU was given, which appears as its
// driver probes it.
func findDisk(serial string, wait time.Duration) (string, error) {
	for deadline := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		names, _ := filepath.Glob("/sys/block/vd*/serial")
		for _, name := range names {
			b, err := os.ReadFile(name)
			if err == nil && strings.TrimSpace(string(b)) == serial {
				return filepath.Join("/dev", filepath.Base(filepath.Dir(name))), nil
			}
		}
		if time.Now().After(deadline) {
			return "", errors.New("no disk " + serial)
		}
	}
}

// mountSystem makes the disk the root of the VM, read-only, with /run, /tmp,
// the home of the browser and the downloads in memory. The root is moved,
// not only changed: Firefox makes the namespaces of its own sandbox, which
// the kernel refuses under a chroot.
func mountSystem() error {
	params, err := os.ReadFile(systemVerity)
	if err != nil {
		return err
	}
	disk, err := findDisk(systemSerial, 10*time.Second)
	if err != nil {
		return err
	}
	device, err := vminit.OpenVerity("system", disk, params)
	if err != nil {
		return err
	}
	if err := os.Mkdir(systemRoot, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(device, systemRoot, "erofs", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		return fmt.Errorf("mount %s: %w", device, err)
	}
	const private = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	for _, m := range []struct {
		source, dir, fs string
		flags           uintptr
		data            string
	}{
		// Each account sees its own processes alone.
		{"proc", "/proc", "proc", private, "hidepid=invisible"},
		{"/sys", "/sys", "", syscall.MS_MOVE, ""},
		{"/dev", "/dev", "", syscall.MS_MOVE, ""},
		{"tmpfs", "/run", "tmpfs", private, "mode=0755,size=16m"},
		{"tmpfs", "/tmp", "tmpfs", private, "mode=1777,size=25%"},
		{"tmpfs", homeDir, "tmpfs", private, "mode=0700,size=25%,uid=" + browserID + ",gid=" + browserID},
	} {
		if err := syscall.Mount(m.source, filepath.Join(systemRoot, m.dir), m.fs, m.flags, m.data); err != nil {
			return fmt.Errorf("mount %s: %w", m.dir, err)
		}
	}
	if err := os.Chdir(systemRoot); err != nil {
		return err
	}
	if err := syscall.Mount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move root: %w", err)
	}
	if err := errors.Join(syscall.Chroot("."), os.Chdir("/")); err != nil {
		return fmt.Errorf("root: %w", err)
	}
	if err := os.Mkdir("/dev/shm", 0o1777); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "/dev/shm", "tmpfs", private, "mode=1777,size=50%"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	return errors.Join(
		os.Mkdir(filepath.Dir(machineID), 0o755),
		os.WriteFile(machineID, []byte(hex.EncodeToString(id)+"\n"), 0o444),
		os.WriteFile(resolvConf, nil, 0o644),
		os.Mkdir(runtimeDir, 0o700),
		os.Chown(runtimeDir, vminit.WorkerUID, vminit.WorkerUID),
	)
}

// describeDevices writes in data what udev would say of the screen, the
// keyboard and the pointer QEMU gives the VM: libinput takes no other device
// than those it describes. The VM has these three alone, for its whole life,
// known by their names; it runs no udev, and any other device is left out.
func describeDevices(sys, data string) error {
	if err := os.MkdirAll(data, 0o755); err != nil {
		return err
	}
	describe := func(kind, dir string, properties ...string) error {
		b, err := os.ReadFile(filepath.Join(dir, "dev"))
		if err != nil {
			return err
		}
		number := strings.TrimSpace(string(b))
		major, minor, ok := strings.Cut(number, ":")
		_, e1 := strconv.ParseUint(major, 10, 32)
		_, e2 := strconv.ParseUint(minor, 10, 32)
		if !ok || e1 != nil || e2 != nil {
			return fmt.Errorf("device number %q", number)
		}
		text := "I:1\n"
		for _, p := range properties {
			text += "E:" + p + "=1\n"
		}
		return os.WriteFile(filepath.Join(data, kind+number), []byte(text), 0o644)
	}
	cards, _ := filepath.Glob(filepath.Join(sys, "class/drm/card[0-9]"))
	if len(cards) == 0 {
		return errors.New("no screen")
	}
	for _, card := range cards {
		if err := describe("c", card); err != nil {
			return err
		}
	}
	found := map[string]bool{}
	events, _ := filepath.Glob(filepath.Join(sys, "class/input/event*"))
	for _, event := range events {
		b, err := os.ReadFile(filepath.Join(event, "device/name"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(b))
		switch name {
		case "QEMU Virtio Keyboard":
			err = describe("c", event, "ID_INPUT", "ID_INPUT_KEY", "ID_INPUT_KEYBOARD")
		case "QEMU Virtio Tablet":
			err = describe("c", event, "ID_INPUT", "ID_INPUT_MOUSE")
		default:
			continue
		}
		if err != nil {
			return err
		}
		found[name] = true
	}
	if len(found) != 2 {
		return fmt.Errorf("keyboard or pointer missing: %v", found)
	}
	return nil
}

// followClock sets the clock of the VM to that of the computer, whose time
// the clock of QEMU keeps while a snapshot sleeps.
func followClock() {
	rtc, err := os.Open("/dev/rtc0")
	if err != nil {
		return
	}
	defer rtc.Close()
	t, err := unix.IoctlGetRTCTime(int(rtc.Fd()))
	if err != nil {
		return
	}
	vminit.SetClock(time.Date(int(t.Year)+1900, time.Month(t.Mon+1), int(t.Mday), int(t.Hour), int(t.Min), int(t.Sec), 0, time.UTC).UnixNano())
}

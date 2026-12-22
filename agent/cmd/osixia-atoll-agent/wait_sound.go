package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The wait for the sound, on our ISO, before the loading of modules is
// locked (system-builder, modules.go; ARCHITECTURE.md 6.0.1, « Chargement
// des modules verrouillé »): the card of a sound controller with a DSP
// (Intel SOF, SoundWire) appears once the firmware of the DSP has started,
// often after udev has settled, and its machine driver and codecs load only
// then. Without the wait the lock would come first and the computer would
// have no sound until the next start.

// soundWaitLimit is the longest wait: past it, the lock is set anyway.
const soundWaitLimit = 30 * time.Second

// soundPollInterval rechecks /sys while waiting when the uevents of the
// kernel cannot be followed.
const soundPollInterval = 500 * time.Millisecond

// soundControllerClasses are the PCI classes of sound controllers, class
// and subclass: audio device and HD Audio (Intel HDA, SOF, GPU HDMI). The
// other multimedia devices (0x0480: AMD ACP, but also cameras) may never
// have a card and are left out.
var soundControllerClasses = map[uint64]bool{0x0401: true, 0x0403: true}

// soundSkippedDrivers are not waited for: vfio-pci and pci-stub hold a
// controller without making a card of it; the AVS driver of Intel registers
// its cards apart from the controller (platform devices without parent).
var soundSkippedDrivers = map[string]bool{"vfio-pci": true, "pci-stub": true, "snd_soc_avs": true}

// soundPending gives the PCI sound controllers of sys bound to a sound
// driver without a registered card: a card of /sys/class/sound whose device
// is the controller or one of its children (the machine driver of SOF is a
// platform device under the controller). Read from the kernel's sysfs; a
// controller unreadable is left out rather than waited for.
func soundPending(sys string) ([]string, error) {
	devices, err := os.ReadDir(filepath.Join(sys, "bus/pci/devices"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var controllers, paths []string
	for _, d := range devices {
		dir := filepath.Join(sys, "bus/pci/devices", d.Name())
		class, err := readSmall(filepath.Join(dir, "class"), 64)
		if err != nil {
			continue
		}
		c, err := strconv.ParseUint(strings.TrimSpace(string(class)), 0, 32)
		if err != nil || !soundControllerClasses[c>>8] {
			continue
		}
		driver, err := os.Readlink(filepath.Join(dir, "driver"))
		if err != nil || soundSkippedDrivers[filepath.Base(driver)] {
			continue
		}
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		controllers = append(controllers, d.Name()+" ("+filepath.Base(driver)+")")
		paths = append(paths, real)
	}
	if len(controllers) == 0 {
		return nil, nil
	}
	var cards []string
	entries, err := os.ReadDir(filepath.Join(sys, "class/sound"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		n := strings.TrimPrefix(e.Name(), "card")
		if n == e.Name() || n == "" || strings.Trim(n, "0123456789") != "" {
			continue
		}
		if real, err := filepath.EvalSymlinks(filepath.Join(sys, "class/sound", e.Name())); err == nil {
			cards = append(cards, real)
		}
	}
	var pending []string
	for i, p := range paths {
		found := false
		for _, c := range cards {
			if strings.HasPrefix(c, p+string(filepath.Separator)) {
				found = true
				break
			}
		}
		if !found {
			pending = append(pending, controllers[i])
		}
	}
	return pending, nil
}

// waitSound waits, at most limit, until soundPending finds nothing, checking
// again at each signal of changes; it gives the time waited and the
// controllers still without card, empty once the sound is ready.
func waitSound(ctx context.Context, sys string, limit time.Duration, changes <-chan struct{}) (time.Duration, []string) {
	start := time.Now()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	var pending []string
	for {
		p, err := soundPending(sys)
		if err != nil {
			log.Printf("wait-sound: %v", err)
		} else {
			pending = p
		}
		if err == nil && len(pending) == 0 {
			return time.Since(start), nil
		}
		select {
		case <-changes:
		case <-timer.C:
			return time.Since(start), pending
		case <-ctx.Done():
			return time.Since(start), pending
		}
	}
}

// soundChanges signals the uevents of the kernel about sound cards and PCI
// drivers, followed from before the first check so none is missed; or, when
// they cannot be followed, every soundPollInterval. An event only makes
// /sys read again: one forged could not make the sound seem ready.
func soundChanges(ctx context.Context) <-chan struct{} {
	changes := make(chan struct{}, 1)
	notify := func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}
	poll := func(err error) {
		log.Printf("wait-sound: kernel events: %v: checking every %v", err, soundPollInterval)
		t := time.NewTicker(soundPollInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				notify()
			case <-ctx.Done():
				return
			}
		}
	}
	f, err := ueventSocket()
	if err != nil {
		go poll(err)
		return changes
	}
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := f.Read(buf)
			switch {
			case errors.Is(err, unix.ENOBUFS):
				// Events lost: check again.
				notify()
			case err != nil:
				if ctx.Err() == nil {
					poll(err)
				}
				return
			case soundEvent(buf[:n]):
				notify()
			}
		}
	}()
	return changes
}

// soundEvent tells whether a uevent of the kernel may change soundPending:
// a sound device, or a PCI device bound or unbound.
func soundEvent(msg []byte) bool {
	for _, field := range bytes.Split(msg, []byte{0}) {
		if bytes.Equal(field, []byte("SUBSYSTEM=sound")) || bytes.Equal(field, []byte("SUBSYSTEM=pci")) {
			return true
		}
	}
	return false
}

// ueventSocket listens to the uevents of the kernel, read through the
// runtime's poller.
func ueventSocket() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "uevent"), nil
}

// waitForSound, on our ISO, run before the lock of the modules: the time
// waited, said in the journal, and at the limit the controllers whose sound
// may stay silent until the next start.
func waitForSound(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	waited, pending := waitSound(ctx, "/sys", soundWaitLimit, soundChanges(ctx))
	waited = waited.Round(10 * time.Millisecond)
	if len(pending) > 0 {
		log.Printf("wait-sound: sound not ready after %v, modules locked anyway: %s may stay silent until the next start", waited, strings.Join(pending, ", "))
		return
	}
	log.Printf("wait-sound: sound ready after %v", waited)
}

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// usbipHost is the driver of the kernel that exports a device over USB/IP
// (scripts/build-usbvm.sh).
const usbipHost = "/sys/bus/usb/drivers/usbip-host"

// The states of a device of usbip-host, in usbip_status
// (drivers/usb/usbip/usbip_common.h): it serves a stream while used.
const usbipUsed = "2"

// lent holds the devices lent to the computer: no Redirect stream takes
// them meanwhile, nor a second Lend.
var lent = struct {
	sync.Mutex
	by map[string]bool
}{by: map[string]bool{}}

func isLent(busID string) bool {
	lent.Lock()
	defer lent.Unlock()
	return lent.by[busID]
}

// speeds maps the speed sysfs gives, in Mbit/s, to enum usb_device_speed,
// which vhci_hcd of the computer expects.
var speeds = map[string]uint32{"1.5": 1, "12": 2, "480": 3, "5000": 5, "10000": 6, "20000": 6}

// lendDevice lends the device busID to the computer: it binds it to
// usbip-host, tells the computer its address and speed, then gives stream to
// the kernel, which serves the device until the computer lets it go, either
// side fails, or the device leaves. The device then goes back to its
// drivers in the VM.
func lendDevice(stream *os.File, busID string, number uint32) error {
	fail := func(err error) error {
		_ = frame.Write(stream, &usbvmv1.Lent{Error: err.Error()}, usbvm.MaxFrame)
		return err
	}
	if !usbvm.ValidBusID(busID) {
		return fail(errors.New("bus identifier"))
	}
	releaseUpdate, err := store.Transfer(busID)
	if err != nil {
		return fail(err)
	}
	defer releaseUpdate()
	lent.Lock()
	if lent.by[busID] {
		lent.Unlock()
		return fail(errors.New("already lent"))
	}
	lent.by[busID] = true
	lent.Unlock()
	defer func() {
		lent.Lock()
		delete(lent.by, busID)
		lent.Unlock()
	}()
	// An environment that had the device lets it go first; its stream gives
	// the device back to its drivers before leaving the list.
	redirects.Lock()
	former := redirects.by[busID]
	redirects.Unlock()
	if former != nil {
		former.stop()
		<-former.stopped
		for range 50 {
			redirects.Lock()
			gone := redirects.by[busID] != former
			redirects.Unlock()
			if gone {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	dir := filepath.Join("/sys/bus/usb/devices", busID)
	read := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		return strings.TrimSpace(string(b)), err
	}
	bus, err1 := read("busnum")
	dev, err2 := read("devnum")
	speed, err3 := read("speed")
	if err := errors.Join(err1, err2, err3); err != nil {
		return fail(err)
	}
	busNum, err1 := strconv.ParseUint(bus, 10, 16)
	devNum, err2 := strconv.ParseUint(dev, 10, 16)
	if err := errors.Join(err1, err2); err != nil {
		return fail(err)
	}
	usbSpeed, ok := speeds[speed]
	if !ok {
		return fail(fmt.Errorf("speed %q", speed))
	}
	// As usbip bind does: usbip-host takes only the devices listed, the
	// device leaves its driver, then usbip-host takes it.
	if err := os.WriteFile(filepath.Join(usbipHost, "match_busid"), []byte("add "+busID), 0); err != nil {
		return fail(fmt.Errorf("usbip-host: %w", err))
	}
	defer func() {
		_ = os.WriteFile(filepath.Join(usbipHost, "match_busid"), []byte("del "+busID), 0)
		// Back to the drivers of the VM, as when it was plugged in.
		if err := os.WriteFile("/sys/bus/usb/drivers_probe", []byte(busID), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("lend %s: back to its driver: %v", busID, err)
		}
		rebind(busID)
	}()
	if _, err := os.Lstat(filepath.Join(dir, "driver")); err == nil {
		if err := os.WriteFile(filepath.Join(dir, "driver", "unbind"), []byte(busID), 0); err != nil {
			return fail(fmt.Errorf("unbind: %w", err))
		}
	}
	if err := os.WriteFile(filepath.Join(usbipHost, "bind"), []byte(busID), 0); err != nil {
		return fail(fmt.Errorf("usbip-host bind: %w", err))
	}
	defer func() { _ = os.WriteFile(filepath.Join(usbipHost, "unbind"), []byte(busID), 0) }()
	// Bound by its socket: still the device asked for.
	if !samePlugged(busID, number) {
		return fail(errors.New("another device"))
	}
	if err := frame.Write(stream, &usbvmv1.Lent{BusNum: uint32(busNum), DevNum: uint32(devNum), Speed: usbSpeed}, usbvm.MaxFrame); err != nil {
		return err
	}
	// The kernel takes its own reference to the socket: from here on, this
	// agent never reads nor writes the stream, it only waits for its end.
	// Fd puts it back in blocking mode, as the kernel expects.
	fd := stream.Fd()
	if err := os.WriteFile(filepath.Join(dir, "usbip_sockfd"), []byte(strconv.FormatUint(uint64(fd), 10)), 0); err != nil {
		return fmt.Errorf("usbip_sockfd: %w", err)
	}
	log.Printf("lend %s: started (speed %s Mbit/s)", busID, speed)
	// Woken when the stream ends, never by its data: the computer let the
	// device go, or the kernel ended the stream as the device left. This
	// agent never reads it.
	for {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
		if _, err := unix.Poll(fds, -1); err != nil && !errors.Is(err, unix.EINTR) {
			log.Printf("lend %s: %v", busID, err)
			break
		}
		if fds[0].Revents&(unix.POLLRDHUP|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			break
		}
	}
	// The kernel lets the device go once its stream ends.
	for range 50 {
		if status, err := read("usbip_status"); err != nil || status != usbipUsed {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Printf("lend %s: ended", busID)
	return nil
}

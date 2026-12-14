package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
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

// The kernel loads the firmware of an adapter when it appears, after which
// the adapter can be held: setupWait bounds the wait.
const setupWait = 15 * time.Second

// adapters holds the stream of each Bluetooth adapter held: a new stream
// for one ends the former.
var adapters = struct {
	sync.Mutex
	by map[string]func()
}{by: map[string]func(){}}

// serveBluetooth holds the Bluetooth adapter of the device busID for
// osixia-atoll-agent: its kernel driver loads its firmware, then the HCI user
// channel takes it whole from the kernel of the VM, which no longer drives
// it, and its packets go to the stream and back as they are, until either
// ends (ARCHITECTURE.md 11.6.1).
func serveBluetooth(stream *os.File, busID string) error {
	if !usbvm.ValidBusID(busID) {
		return errors.New("bus identifier")
	}
	adapters.Lock()
	former := adapters.by[busID]
	adapters.Unlock()
	if former != nil {
		former()
	}
	var socket *os.File
	for deadline := time.Now().Add(setupWait); ; time.Sleep(200 * time.Millisecond) {
		index, err := hciIndex(busID)
		if err == nil {
			socket, err = userChannel(index)
		}
		if err == nil {
			break
		}
		// Busy while the kernel loads its firmware; gone with a former
		// stream until the kernel lets it go.
		if time.Now().After(deadline) {
			return err
		}
	}
	stop := sync.OnceFunc(func() {
		socket.Close()
		stream.Close()
	})
	adapters.Lock()
	adapters.by[busID] = stop
	adapters.Unlock()
	defer func() {
		stop()
		adapters.Lock()
		delete(adapters.by, busID)
		adapters.Unlock()
	}()
	if err := frame.Write(stream, &usbvmv1.BluetoothStarted{Started: true}, usbvm.MaxFrame); err != nil {
		return err
	}
	log.Printf("bluetooth %s: held", busID)
	done := make(chan struct{}, 2)
	// Each read of the socket is one packet, its type byte first.
	go func() { _, _ = io.Copy(stream, socket); done <- struct{}{} }()
	// Each write to the socket must be one packet.
	go func() {
		r := bufio.NewReader(stream)
		for {
			packet, err := usbvm.ReadH4(r, usbvm.H4Command, usbvm.H4ACL, usbvm.H4SCO, usbvm.H4ISO)
			if err != nil {
				break
			}
			if _, err := socket.Write(packet); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
	log.Printf("bluetooth %s: let go", busID)
	return nil
}

// hciIndex is the index of the Bluetooth adapter of the device busID, as
// its function names it in sysfs, hciN.
func hciIndex(busID string) (uint16, error) {
	names, _ := filepath.Glob(filepath.Join("/sys/bus/usb/devices", busID+":*", "bluetooth", "hci*"))
	for _, n := range names {
		if i, err := strconv.ParseUint(strings.TrimPrefix(filepath.Base(n), "hci"), 10, 16); err == nil {
			return uint16(i), nil
		}
	}
	return 0, fmt.Errorf("no Bluetooth adapter on %s", busID)
}

// userChannel takes the adapter index from the kernel through the HCI user
// channel; non-blocking, it goes through the poller of Go, closing it ends
// a read in progress.
func userChannel(index uint16) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.BTPROTO_HCI)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrHCI{Dev: index, Channel: unix.HCI_CHANNEL_USER}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("hci%d: %w", index, err)
	}
	return os.NewFile(uintptr(fd), "hci"), nil
}

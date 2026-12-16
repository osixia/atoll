package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// usbredirect serves a device over the usbredir protocol, the redirection
// USB of QEMU (scripts/build-usbvm.sh).
const usbredirect = "/usr/bin/usbredirect"

// redirectUID is the account usbredirect runs as: no other process of the
// VM has it, and it owns nothing but the node of the device it serves.
const redirectUID = 64000

// redirects holds the stream of each device redirected: a new stream for a
// device ends the former.
var redirects = struct {
	sync.Mutex
	by map[string]*redirection
}{by: map[string]*redirection{}}

// redirection is the stream of a device: stop ends it, and stopped closes
// once its usbredirect has let the device go.
type redirection struct {
	stop    func()
	stopped chan struct{}
}

// serveRedirects accepts the streams of osixia-atoll-agent on usbvm.StreamPort,
// each for one request, until the VM ends.
func serveRedirects() {
	for {
		if err := listenRedirects(); err != nil {
			log.Printf("redirect: %v", err)
		}
		time.Sleep(time.Second)
	}
}

func listenRedirects() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: usbvm.StreamPort}); err != nil {
		return err
	}
	if err := unix.Listen(fd, 4); err != nil {
		return err
	}
	for {
		// Non-blocking, the stream goes through the poller of Go: closing it
		// ends a read in progress.
		conn, peer, err := unix.Accept4(fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if err != nil {
			return err
		}
		// Only osixia-atoll-agent opens streams: vsock carries no other VM.
		if vm, ok := peer.(*unix.SockaddrVM); !ok || vm.CID != unix.VMADDR_CID_HOST {
			unix.Close(conn)
			continue
		}
		go serveStream(os.NewFile(uintptr(conn), "vsock"))
	}
}

// serveStream serves what the stream of osixia-atoll-agent asks for: a device,
// through usbredirect, until either side ends, or the files of a storage
// device (files.go).
func serveStream(stream *os.File) {
	defer stream.Close()
	var r usbvmv1.HostRequest
	// A part of a file to write comes in it (WriteFile), as the files read.
	if err := frame.Read(stream, &r, usbvm.MaxFile, nil); err != nil {
		log.Printf("stream: %v", err)
		return
	}
	switch body := r.Body.(type) {
	case *usbvmv1.HostRequest_Redirect:
		if err := redirectDevice(stream, body.Redirect.BusId); err != nil {
			log.Printf("redirect %s: %v", body.Redirect.BusId, err)
		}
	case *usbvmv1.HostRequest_ListFiles:
		_ = frame.Write(stream, listFiles(body.ListFiles), usbvm.MaxFile)
	case *usbvmv1.HostRequest_ReadFile:
		_ = frame.Write(stream, readFile(body.ReadFile), usbvm.MaxFile)
	case *usbvmv1.HostRequest_WriteFile:
		_ = frame.Write(stream, store.Write(body.WriteFile), usbvm.MaxFile)
	case *usbvmv1.HostRequest_Input:
		serveInput(stream)
	case *usbvmv1.HostRequest_Play:
		if err := serveAudio(stream, body.Play.BusId, true); err != nil {
			log.Printf("audio %s: %v", body.Play.BusId, err)
		}
	case *usbvmv1.HostRequest_Record:
		if err := serveAudio(stream, body.Record.BusId, false); err != nil {
			log.Printf("audio %s: %v", body.Record.BusId, err)
		}
	case *usbvmv1.HostRequest_Bluetooth:
		if err := serveBluetooth(stream, body.Bluetooth.BusId); err != nil {
			log.Printf("bluetooth %s: %v", body.Bluetooth.BusId, err)
		}
	case *usbvmv1.HostRequest_Lend:
		if err := lendDevice(stream, body.Lend.BusId); err != nil {
			log.Printf("lend %s: %v", body.Lend.BusId, err)
		}
	case *usbvmv1.HostRequest_SecurityKey:
		if err := serveSecurityKey(stream, body.SecurityKey.BusId); err != nil {
			log.Printf("security key %s: %v", body.SecurityKey.BusId, err)
		}
	}
}

// rebind gives the interfaces of the device busID, a valid bus identifier,
// back to their drivers in the VM, as when it was plugged in: usbredirect,
// killed, does not, and a key would have no disk left to read its files
// from. An interface that has a driver, or a device gone, is left alone.
func rebind(busID string) {
	interfaces, _ := filepath.Glob(filepath.Join("/sys/bus/usb/devices", busID+":*"))
	for _, i := range interfaces {
		if _, err := os.Lstat(filepath.Join(i, "driver")); err == nil {
			continue
		}
		if err := os.WriteFile("/sys/bus/usb/drivers_probe", []byte(filepath.Base(i)), 0); err != nil {
			log.Printf("redirect %s: %s back to its driver: %v", busID, filepath.Base(i), err)
		}
	}
}

// redirectDevice runs usbredirect on the device busID and relays it to
// stream.
func redirectDevice(stream *os.File, busID string) error {
	if !usbvm.ValidBusID(busID) {
		return errors.New("bus identifier")
	}
	releaseUpdate, err := store.Transfer(busID)
	if err != nil {
		return err
	}
	defer releaseUpdate()
	// Lent to the computer, the device serves no environment meanwhile.
	if isLent(busID) {
		return errors.New("lent to the computer")
	}
	// Its FIDO function opening a vault, the key serves no environment.
	if isKeyHeld(busID) {
		return errors.New("opening a vault")
	}
	dir := filepath.Join("/sys/bus/usb/devices", busID)
	bus, err1 := os.ReadFile(filepath.Join(dir, "busnum"))
	dev, err2 := os.ReadFile(filepath.Join(dir, "devnum"))
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	// usbredirect only speaks TCP: it connects to the loopback, where only
	// this agent listens, for this device only.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	// A former stream of the device lets it go first.
	redirects.Lock()
	former := redirects.by[busID]
	redirects.Unlock()
	if former != nil {
		former.stop()
		<-former.stopped
	}
	busNum, err1 := strconv.Atoi(strings.TrimSpace(string(bus)))
	devNum, err2 := strconv.Atoi(strings.TrimSpace(string(dev)))
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	// usbredirect runs without privilege, with access to the node of its
	// device only: a device that took it over does not hold the VM.
	node := fmt.Sprintf("/dev/bus/usb/%03d/%03d", busNum, devNum)
	if err := os.Chown(node, redirectUID, redirectUID); err != nil {
		return err
	}
	defer os.Chown(node, 0, 0)
	cmd := exec.Command(usbredirect, "--device", fmt.Sprintf("%d-%d", busNum, devNum), "--to", l.Addr().String())
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: redirectUID, Gid: redirectUID, NoSetGroups: true}}
	if err := cmd.Start(); err != nil {
		return err
	}
	current := &redirection{stopped: make(chan struct{})}
	current.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		stream.Close()
		l.Close()
	})
	redirects.Lock()
	redirects.by[busID] = current
	redirects.Unlock()
	defer func() {
		current.stop()
		<-current.stopped
		redirects.Lock()
		defer redirects.Unlock()
		if redirects.by[busID] == current {
			delete(redirects.by, busID)
			// Back from its environment, unless a new stream took it.
			rebind(busID)
		}
	}()
	go func() {
		_ = cmd.Wait()
		close(current.stopped)
		current.stop()
	}()
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	device, err := l.Accept()
	if err != nil {
		return fmt.Errorf("usbredirect: %w", err)
	}
	defer device.Close()
	log.Printf("redirect %s: started", busID)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(device, stream); done <- struct{}{} }()
	go func() { _, _ = io.Copy(stream, device); done <- struct{}{} }()
	<-done
	log.Printf("redirect %s: ended", busID)
	return nil
}

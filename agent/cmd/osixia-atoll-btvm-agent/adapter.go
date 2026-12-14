package main

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
)

// vhci creates the virtual adapters of the VM (drivers/bluetooth/hci_vhci.c),
// which BlueZ drives as its own.
const vhci = "/dev/vhci"

// serveAdapter takes, on btvm.AdapterPort, the stream osixia-atoll-agent brings
// the HCI packets of the adapter over, from the USB VM, and makes it a
// virtual adapter, one at a time: a new stream ends the former. Only the
// host may connect.
func serveAdapter() {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Fatalf("adapter: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: btvm.AdapterPort}); err != nil {
		log.Fatalf("adapter: %v", err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		log.Fatalf("adapter: %v", err)
	}
	var mu sync.Mutex
	var current *os.File
	for {
		nfd, peer, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
		if err != nil {
			log.Printf("adapter: %v", err)
			continue
		}
		if vm, ok := peer.(*unix.SockaddrVM); !ok || vm.CID != unix.VMADDR_CID_HOST {
			unix.Close(nfd)
			continue
		}
		stream := os.NewFile(uintptr(nfd), "adapter")
		mu.Lock()
		if current != nil {
			current.Close()
		}
		current = stream
		mu.Unlock()
		go func() {
			if err := relay(stream); err != nil {
				log.Printf("adapter: %v", err)
			}
			stream.Close()
		}()
	}
}

// relay makes the stream a virtual adapter until either ends. osixia-atoll-agent
// checked the packets of the USB VM; they are read again here as packets,
// one per write to the virtual adapter.
func relay(stream *os.File) error {
	adapter, err := os.OpenFile(vhci, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer adapter.Close()
	// A primary adapter; the kernel answers with its index.
	if _, err := adapter.Write([]byte{0xff, 0x00}); err != nil {
		return err
	}
	created := make([]byte, 4)
	if n, err := adapter.Read(created); err != nil || n != 4 || created[0] != 0xff {
		return fmt.Errorf("virtual adapter: %v", err)
	}
	log.Printf("adapter: hci%d", uint16(created[2])|uint16(created[3])<<8)
	done := make(chan error, 2)
	go func() {
		// Each read is one packet of BlueZ: a command, or data for a device.
		b := make([]byte, 1+4+0xffff)
		for {
			n, err := adapter.Read(b)
			if err == nil {
				_, err = stream.Write(b[:n])
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		// The adapter sends events and data only.
		r := bufio.NewReader(stream)
		for {
			packet, err := usbvm.ReadH4(r, usbvm.H4ACL, usbvm.H4SCO, usbvm.H4Event, usbvm.H4ISO)
			if err == nil {
				_, err = adapter.Write(packet)
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	err = <-done
	if errors.Is(err, os.ErrClosed) {
		err = nil
	}
	log.Print("adapter: let go")
	return err
}

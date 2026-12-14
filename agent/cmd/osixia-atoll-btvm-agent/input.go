package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/vminput"
)

// serveInput takes, on btvm.InputPort, the stream osixia-atoll-agent reads the
// keyboards and mice of the Bluetooth devices on, from the host only: a new
// one ends the former (internal/vminput).
func serveInput() {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Fatalf("input: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: btvm.InputPort}); err != nil {
		log.Fatalf("input: %v", err)
	}
	if err := unix.Listen(fd, 2); err != nil {
		log.Fatalf("input: %v", err)
	}
	for {
		nfd, peer, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
		if err != nil {
			log.Printf("input: %v", err)
			continue
		}
		if vm, ok := peer.(*unix.SockaddrVM); !ok || vm.CID != unix.VMADDR_CID_HOST {
			unix.Close(nfd)
			continue
		}
		go vminput.Serve(os.NewFile(uintptr(nfd), "input"), bluetoothDevice)
	}
}

// bluetoothDevice tells the Bluetooth device an input device belongs to: on
// the Bluetooth bus (0005), its address is the unique identifier of the
// input device, which the kernel takes from the device.
func bluetoothDevice(_ string, node string) (string, bool) {
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(node, "device", name))
		return strings.TrimSpace(string(b))
	}
	if read("id/bustype") != "0005" {
		return "", false
	}
	address := strings.ToUpper(read("uniq"))
	return address, btvm.ValidAddress(address)
}

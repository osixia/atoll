package main

import (
	"os"
	"strings"

	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vminput"
)

// serveInput announces the keyboards and mice of the USB devices of the VM
// on stream, then sends their events (internal/vminput).
func serveInput(stream *os.File) {
	vminput.Serve(stream, usbDevice)
}

// usbDevice tells the USB device an input device belongs to: the last bus
// identifier of its path in sysfs.
func usbDevice(target, _ string) (string, bool) {
	busID := ""
	for _, part := range strings.Split(target, "/") {
		if usbvm.ValidBusID(part) {
			busID = part
		}
	}
	return busID, busID != ""
}

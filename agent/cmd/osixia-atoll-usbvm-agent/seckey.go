package main

import (
	"errors"
	"log"
	"os"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/usbdev"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// keyWait bounds the wait for the FIDO function of a key just given back
// by an environment, its drivers taking it again (rebind).
const keyWait = 3 * time.Second

// keys holds the security keys whose FIDO function osixia-atoll-agent has: no
// Redirect stream takes them meanwhile, and a new stream for one ends the
// former.
var keys = struct {
	sync.Mutex
	by map[string]func()
}{by: map[string]func(){}}

func isKeyHeld(busID string) bool {
	keys.Lock()
	defer keys.Unlock()
	return keys.by[busID] != nil
}

// serveSecurityKey relays the reports of the FIDO function of the security
// key busID, and those alone, between its hidraw node and the stream,
// until either ends (ARCHITECTURE.md 6.0.1): osixia-atoll-agent opens the vault
// with it. The other functions of the key stay with their drivers in the
// VM, its keyboard serving nobody.
func serveSecurityKey(stream *os.File, busID string) error {
	fail := func(err error) error {
		_ = frame.Write(stream, &usbvmv1.SecurityKeyOpened{Error: err.Error()}, usbvm.MaxFrame)
		return err
	}
	if !usbvm.ValidBusID(busID) {
		return fail(errors.New("bus identifier"))
	}
	if isLent(busID) {
		return fail(errors.New("lent to the computer"))
	}
	keys.Lock()
	former := keys.by[busID]
	keys.Unlock()
	if former != nil {
		former()
	}
	var names []string
	for deadline := time.Now().Add(keyWait); ; time.Sleep(100 * time.Millisecond) {
		if names = usbdev.FIDOHidraw("/sys/bus/usb/devices", busID); len(names) > 0 || time.Now().After(deadline) {
			break
		}
	}
	if len(names) != 1 {
		return fail(errors.New("no single FIDO function"))
	}
	node, err := os.OpenFile("/dev/"+names[0], os.O_RDWR, 0)
	if err != nil {
		return fail(err)
	}
	stop := sync.OnceFunc(func() {
		node.Close()
		stream.Close()
	})
	keys.Lock()
	keys.by[busID] = stop
	keys.Unlock()
	defer func() {
		stop()
		keys.Lock()
		delete(keys.by, busID)
		keys.Unlock()
	}()
	if err := frame.Write(stream, &usbvmv1.SecurityKeyOpened{}, usbvm.MaxFrame); err != nil {
		return err
	}
	log.Printf("security key %s: held", busID)
	done := make(chan struct{}, 2)
	// Each read of hidraw is one report the key sent.
	go func() {
		buf := make([]byte, usbvm.HidReportSize)
		for {
			n, err := node.Read(buf)
			if err != nil || frame.Write(stream, &usbvmv1.HidReport{Data: buf[:n]}, usbvm.MaxFrame) != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	// Each write to hidraw is one report, its number first.
	go func() {
		for {
			var r usbvmv1.HidReport
			if frame.Read(stream, &r, usbvm.MaxFrame, nil) != nil || !usbvm.ValidOutputReport(r.Data) {
				break
			}
			if _, err := node.Write(r.Data); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
	log.Printf("security key %s: let go", busID)
	return nil
}

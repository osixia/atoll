package usbvm

import (
	"context"
	"errors"
	"log"
	"os/exec"
	"time"

	"github.com/osixia/atoll/agent/internal/uevent"
)

// On our ISO, the USB controllers the computer keeps, those that cannot go
// to the USB VM, serve keyboards and mice alone (ARCHITECTURE.md 11.6.1,
// « Quels contrôleurs »): the kernel authorizes no device by default
// (usbcore.authorized_default=0 on the command line of the installed
// system, checked again by DenyByDefault before any USB host driver loads),
// then only the HID and hub interfaces of the devices are authorized
// (authorizeInputs), each bus first set to authorize no interface by
// default. Whatever modules are loaded, the kernel binds no driver to an
// interface not authorized: a key, a headset, a network adapter, plugged in
// before the start or after, are never driven by the computer.

// DenyByDefault makes sure that the USB host controllers added from now on
// authorize no device by default, before osixia-atoll-agent --hold-usb loads
// their drivers: usbcore loaded, for its parameter, then the parameter set
// and read back. An error leaves the drivers to load: none must.
func DenyByDefault(ctx context.Context) error {
	if err := loadUSBCore(ctx); err != nil {
		log.Printf("usbvm: usbcore: %v", err)
	}
	if read(authorizedDefault) != "0" {
		if err := writeFile(authorizedDefault, []byte("0"), 0); err != nil {
			return err
		}
	}
	if read(authorizedDefault) != "0" {
		return errors.New("USB devices still authorized by default")
	}
	return nil
}

// loadUSBCore and settleUdev are variables for the tests.
var (
	loadUSBCore = func(ctx context.Context) error {
		return exec.CommandContext(ctx, "/usr/sbin/modprobe", "-q", "usbcore").Run()
	}
	settleUdev = func(ctx context.Context) {
		_ = exec.CommandContext(ctx, "/usr/bin/udevadm", "settle", "--timeout=10").Run()
	}
)

// keptQuiet is how many passes in a row find nothing more to authorize
// before AuthorizeKeptInputs ends; a variable for the tests.
var keptQuiet = 2

// AuthorizeKeptInputs authorizes the keyboards and mice found at the start
// behind the controllers the computer keeps, the hubs between them
// included, before the loading of modules is locked: the drivers of their
// HID functions load meanwhile. Each hub authorized shows its own devices a
// little later: passes until keptQuiet find nothing more, within ctx. Run by
// osixia-atoll-agent --hold-usb, once the USB host drivers are loaded.
func AuthorizeKeptInputs(ctx context.Context) {
	for quiet := 0; quiet < keptQuiet && ctx.Err() == nil; {
		admissionGeneration.Lock()
		changed := authorizeInputs(usbDevices, driversProbe)
		admissionGeneration.Unlock()
		if changed {
			quiet = 0
			settleUdev(ctx)
			continue
		}
		quiet++
		select {
		case <-ctx.Done():
		case <-time.After(authorizeEvery):
		}
	}
}

// keptRetry is how often KeepInputsOnly looks again without the events of
// the kernel; a variable for the tests.
var keptRetry = 2 * time.Second

// KeepInputsOnly authorizes, for the life of osixia-atoll-agent on our ISO,
// the keyboards, mice and hubs plugged in behind the controllers the
// computer keeps, and nothing else of them: once at its start, then at each
// event of the kernel for USB. Without the events, every keptRetry, so that
// a keyboard plugged in still works. Stopped, it authorizes nothing more:
// what is plugged in meanwhile waits, unauthorized. Nothing when the kernel
// authorizes devices by default, which osixia-atoll-agent --hold-usb never
// leaves on our ISO: an agent started with --installation=iso elsewhere, in
// development, leaves the USB of the computer as it is.
func KeepInputsOnly(ctx context.Context) {
	if read(authorizedDefault) != "0" {
		log.Print("usbvm: USB devices authorized by default: the controllers of the computer left as they are")
		return
	}
	events, err := uevent.Watch("usb")
	if err != nil {
		log.Printf("usbvm: USB events: %v; looking every %s", err, keptRetry)
	}
	for {
		admissionGeneration.Lock()
		authorizeInputs(usbDevices, driversProbe)
		admissionGeneration.Unlock()
		if events == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(keptRetry):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-events:
		}
	}
}

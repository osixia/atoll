package main

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/devhardware"
	"github.com/osixia/atoll/agent/internal/usbvm"
)

// holdUSBControllers, on our ISO, before osixia-atoll-agent starts and the
// loading of modules is locked (system-builder, modules.go), with the
// privileges the agent lacks: the kernel loaded no USB host driver
// (system-builder, KernelCommandLine); the controllers the USB VM will hold
// are kept from them, then the drivers loaded for the others, which the
// computer keeps (ARCHITECTURE.md 11.6.2), with no USB device authorized by
// default, then the keyboards and mice found behind them alone
// (ARCHITECTURE.md 11.6.1, « Quels contrôleurs »). A controller not kept
// stays without driver: nothing plugged in there is driven by the computer.
func holdUSBControllers(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	plan, err := devhardware.Discover("/sys", "/proc/self/mountinfo", "/proc/swaps", nil, nil)
	if err != nil {
		log.Printf("hold-usb: hardware: %v", err)
	}
	var given []string
	if v := plan.Values[devhardware.Controllers]; v != "" {
		given = strings.Split(v, ",")
	}
	if err := usbvm.HoldControllers(given); err != nil {
		// The drivers would take a controller not kept: none loaded.
		log.Printf("hold-usb: %v: USB drivers not loaded", err)
		return
	}
	if err := usbvm.DenyByDefault(ctx); err != nil {
		// The drivers would drive every device plugged in: none loaded.
		log.Printf("hold-usb: %v: USB drivers not loaded", err)
		return
	}
	if err := usbvm.LoadHostDrivers(ctx); err != nil {
		log.Printf("hold-usb: %v", err)
	}
	usbvm.AuthorizeKeptInputs(ctx)
}

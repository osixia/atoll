package usbvm

import (
	"errors"
	"fmt"
	"io"
	"unicode"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	kinds "github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/frame"
)

// Bounds of what the VM may declare: an xHCI bus addresses 127 devices.
const (
	maxDevices    = 127
	maxInterfaces = kinds.MaxUSBFunctions
	maxText       = 255
	maxMemoryKiB  = 64 << 20
)

// Read reads the messages of the VM from r: a hello first, then device lists
// until r fails or a message is invalid, which ends the connection.
func Read(r io.Reader, hello func(*usbvmv1.Hello), devices func(*usbvmv1.Devices), started func()) error {
	first := true
	for {
		var m usbvmv1.VmMessage
		if err := frame.Read(r, &m, MaxFrame, started); err != nil {
			return err
		}
		switch body := m.Body.(type) {
		case *usbvmv1.VmMessage_Hello:
			if !first {
				return errors.New("second hello")
			}
			if err := checkText(body.Hello.Kernel, 64); err != nil {
				return fmt.Errorf("hello: %w", err)
			}
			hello(body.Hello)
		case *usbvmv1.VmMessage_Devices:
			if first {
				return errors.New("devices before hello")
			}
			if err := check(body.Devices.Devices); err != nil {
				return fmt.Errorf("devices: %w", err)
			}
			// Its memory left, within the largest VM it could be.
			if body.Devices.AvailableKib > maxMemoryKiB {
				return errors.New("devices: memory out of range")
			}
			devices(body.Devices)
		default:
			return errors.New("empty message")
		}
		first = false
	}
}

func check(devices []*usbvmv1.Device) error {
	if len(devices) > maxDevices {
		return errors.New("too many devices")
	}
	seen := map[string]bool{}
	for _, d := range devices {
		if !busID.MatchString(d.BusId) || seen[d.BusId] {
			return fmt.Errorf("bus identifier %q", d.BusId)
		}
		seen[d.BusId] = true
		if d.VendorId > 0xffff || d.ProductId > 0xffff || d.DeviceClass > 0xff || d.SpeedKbps > 100_000_000 {
			return fmt.Errorf("%s: value out of range", d.BusId)
		}
		if len(d.Interfaces) > maxInterfaces {
			return fmt.Errorf("%s: too many interfaces", d.BusId)
		}
		for _, i := range d.Interfaces {
			if i == nil || i.Class > 0xff || i.Subclass > 0xff || i.Protocol > 0xff {
				return fmt.Errorf("%s: interface out of range", d.BusId)
			}
		}
		for _, s := range []string{d.Manufacturer, d.Product, d.Serial} {
			if err := checkText(s, maxText); err != nil {
				return fmt.Errorf("%s: %w", d.BusId, err)
			}
		}
	}
	return nil
}

// checkText bounds a declared string; Protobuf already guarantees UTF-8.
func checkText(s string, max int) error {
	if len(s) > max {
		return errors.New("text too long")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("control character")
		}
	}
	return nil
}

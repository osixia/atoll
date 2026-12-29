package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/hidups"
	"github.com/osixia/atoll/agent/internal/usbdev"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

const (
	// upsPeriod is how often what a UPS does not tell by itself is asked;
	// only while one is plugged in.
	upsPeriod = 10 * time.Second
	// upsMisses is how many times in a row it may not answer before its
	// supply is unknown.
	upsMisses = 3
	// hidWait bounds the wait for the drivers of a HID device.
	hidWait = 3 * time.Second
)

// upsReader reads the UPS plugged in, the first when there are several
// (ARCHITECTURE.md 10.3), and gives what it tells to report. It belongs to
// scan.
type upsReader struct {
	report func(*usbvmv1.Ups)
	bus    string
	number uint32
	stop   chan struct{}
}

// follow reads the UPS of an inventory, until another one has none.
func (r *upsReader) follow(devices []*usbvmv1.Device) {
	var ups *usbvmv1.Device
	for _, d := range devices {
		if d.Ups {
			ups = d
			break
		}
	}
	if ups != nil && r.stop != nil && ups.BusId == r.bus && ups.Number == r.number {
		return
	}
	if r.stop != nil {
		close(r.stop)
		r.stop = nil
	}
	if ups == nil {
		r.report(nil)
		return
	}
	r.bus, r.number, r.stop = ups.BusId, ups.Number, make(chan struct{})
	bus, stop, report := r.bus, r.stop, r.report
	report(&usbvmv1.Ups{BusId: bus})
	go func() {
		for {
			err := readUPS(bus, stop, func(u *usbvmv1.Ups) {
				select {
				case <-stop:
				default:
					report(u)
				}
			})
			select {
			case <-stop:
				return
			case <-time.After(upsPeriod):
			}
			log.Printf("UPS %s: %v", bus, err)
		}
	}()
}

// readUPS reads the UPS bus until stop, or an error, which leaves its supply
// unknown.
func readUPS(bus string, stop <-chan struct{}, report func(*usbvmv1.Ups)) error {
	defer report(&usbvmv1.Ups{BusId: bus})
	names := usbdev.UPSHidraw("/sys/bus/usb/devices", bus)
	if len(names) == 0 {
		return errors.New("no HID function")
	}
	rd, err := os.ReadFile(filepath.Join("/sys/class/hidraw", names[0], "device/report_descriptor"))
	if err != nil {
		return err
	}
	layout, ok := hidups.Parse(rd)
	if !ok {
		return errors.New("nothing read in its reports")
	}
	// Read only: nothing is ever written to a UPS.
	node, err := os.OpenFile("/dev/"+names[0], os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer node.Close()
	done := make(chan struct{})
	defer close(done)
	reports, failed := make(chan []byte), make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := node.Read(buf)
			if err != nil {
				failed <- err
				return
			}
			select {
			case reports <- append([]byte(nil), buf[:n]...):
			case <-done:
				return
			}
		}
	}()
	values := hidups.Values{}
	answered := map[byte]bool{}
	misses := 0
	ask := func() {
		missed := false
		for number, size := range layout.Features() {
			report, err := featureReport(node, number, size)
			if err == nil {
				answered[number] = true
				layout.Feature(values, number, report)
			} else if answered[number] {
				missed = true
			}
		}
		if missed {
			misses++
		} else {
			misses = 0
		}
	}
	state := func() *usbvmv1.Ups {
		if misses >= upsMisses {
			return &usbvmv1.Ups{BusId: bus}
		}
		return upsMessage(bus, values.State())
	}
	log.Printf("UPS %s: followed", bus)
	ask()
	told := state()
	report(told)
	ticker := time.NewTicker(upsPeriod)
	defer ticker.Stop()
	for {
		tick := false
		select {
		case <-stop:
			return nil
		case err := <-failed:
			return err
		case data := <-reports:
			layout.Input(values, data)
		case <-ticker.C:
			ask()
			tick = true
		}
		next := state()
		if !tick {
			// The time left moves at each report: with the next question.
			next.Minutes = told.Minutes
			if next.Supply != told.Supply {
				next = state()
			}
		}
		if !proto.Equal(next, told) {
			told = next
			report(told)
		}
	}
}

// upsMessage is s for osixia-atoll-agent.
func upsMessage(bus string, s hidups.State) *usbvmv1.Ups {
	u := &usbvmv1.Ups{BusId: bus, Charging: s.Charging, Critical: s.Critical}
	switch {
	case s.OnMains:
		u.Supply = usbvmv1.UpsSupply_UPS_SUPPLY_MAINS
	case s.OnBattery:
		u.Supply = usbvmv1.UpsSupply_UPS_SUPPLY_BATTERY
		u.Minutes = uint32(s.Minutes)
	}
	if s.Percentage >= 0 {
		u.Percentage = proto.Uint32(uint32(s.Percentage))
	}
	return u
}

// featureReport asks for the feature report number, of size bytes with its
// number (HIDIOCGFEATURE).
func featureReport(node *os.File, number byte, size int) ([]byte, error) {
	buf := make([]byte, size)
	buf[0] = number
	raw, err := node.SyscallConn()
	if err != nil {
		return nil, err
	}
	var n uintptr
	var errno unix.Errno
	request := uintptr(3<<30 | size<<16 | 'H'<<8 | 0x07)
	if err := raw.Control(func(fd uintptr) {
		n, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(&buf[0])))
	}); err != nil {
		return nil, err
	}
	if errno != 0 {
		return nil, errno
	}
	return buf[:min(int(n), size)], nil
}

// refuseUPS refuses to serve a UPS to an islet, which could order it to cut
// the power (ARCHITECTURE.md 10.4). Just plugged in, or just back from an
// islet, a device may have told its kind before its drivers read it.
func refuseUPS(bus string) error {
	for deadline := time.Now().Add(hidWait); !usbdev.HIDRead(usbDevices, bus) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	if len(usbdev.UPSHidraw(usbDevices, bus)) > 0 {
		return errors.New("a UPS")
	}
	return nil
}

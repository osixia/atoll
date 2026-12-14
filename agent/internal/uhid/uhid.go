// Package uhid declares to the kernel of the computer a FIDO function whose
// reports osixia-atoll-agent carries, through /dev/uhid (Documentation/hid/uhid.rst):
// the security key of the USB VM, for the tools that open a vault
// (ARCHITECTURE.md 6.0.1). The kernel reads only the report descriptor
// given here, never one a device declares: no keyboard can come through.
package uhid

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The events of uhid (include/uapi/linux/uhid.h) and their sizes: struct
// uhid_event is packed, a type then the largest of its requests,
// uhid_create2_req.
const (
	evDestroy        = 1
	evOutput         = 6
	evGetReport      = 9
	evGetReportReply = 10
	evCreate2        = 11
	evInput2         = 12
	evSetReport      = 13
	evSetReportReply = 14

	dataMax   = 4096
	eventSize = 4 + 128 + 64 + 64 + 2 + 2 + 4*4 + dataMax
	busUSB    = 0x03
)

// FIDODescriptor declares one FIDO function, 64-byte reports each way,
// without report numbers, as security keys do (FIDO CTAP, « USB HID »).
var FIDODescriptor = []byte{
	0x06, 0xd0, 0xf1, // Usage Page (FIDO)
	0x09, 0x01, // Usage (CTAPHID)
	0xa1, 0x01, // Collection (Application)
	0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, // Input, 64 bytes
	0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02, // Output, 64 bytes
	0xc0, // End Collection
}

// ReportSize is the size of a report of FIDODescriptor.
const ReportSize = 64

// Device is a FIDO function declared to the kernel: Reports gives what a
// program writes to its hidraw node, Send gives it what the key answered.
type Device struct {
	file *os.File
	// Path is its hidraw node, as /dev/hidraw3.
	Path    string
	reports chan []byte
	done    chan struct{}
	once    sync.Once
	wmu     sync.Mutex
}

// Paths of the kernel; moved by the tests.
var (
	uhidPath   = "/dev/uhid"
	sysHidraw  = "/sys/class/hidraw"
	devDir     = "/dev"
	appearWait = 3 * time.Second
)

// Create declares a FIDO function under the unique name uniq, then waits
// for its hidraw node.
func Create(uniq string) (*Device, error) {
	if uniq == "" || len(uniq) >= 64 || strings.ContainsAny(uniq, "\x00\n/") {
		return nil, errors.New("uhid: unique name")
	}
	f, err := os.OpenFile(uhidPath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("uhid: %w", err)
	}
	ev := make([]byte, eventSize)
	binary.LittleEndian.PutUint32(ev[0:], evCreate2)
	copy(ev[4:4+127], "Osixia Atoll security key")
	copy(ev[4+128:4+128+63], "osixia-atoll")
	copy(ev[4+192:4+192+63], uniq)
	o := 4 + 256
	binary.LittleEndian.PutUint16(ev[o:], uint16(len(FIDODescriptor)))
	binary.LittleEndian.PutUint16(ev[o+2:], busUSB)
	// vendor, product, version, country: none.
	copy(ev[o+4+16:], FIDODescriptor)
	if _, err := f.Write(ev); err != nil {
		f.Close()
		return nil, fmt.Errorf("uhid create: %w", err)
	}
	d := &Device{file: f, reports: make(chan []byte, 16), done: make(chan struct{})}
	go d.read()
	path, err := waitNode(uniq)
	if err != nil {
		d.Close()
		return nil, err
	}
	d.Path = path
	return d, nil
}

// waitNode finds the hidraw node of the device of uniq.
func waitNode(uniq string) (string, error) {
	deadline := time.Now().Add(appearWait)
	for {
		nodes, _ := filepath.Glob(filepath.Join(sysHidraw, "hidraw*"))
		for _, n := range nodes {
			raw, err := os.ReadFile(filepath.Join(n, "device", "uevent"))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				if line == "HID_UNIQ="+uniq {
					path := filepath.Join(devDir, filepath.Base(n))
					if _, err := os.Stat(path); err == nil {
						return path, nil
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return "", errors.New("uhid: no hidraw node appeared")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// read takes the events of the kernel: the reports a program writes, and
// the requests of reports, which a FIDO function does not serve.
func (d *Device) read() {
	defer d.Close()
	defer close(d.reports)
	ev := make([]byte, eventSize)
	for {
		n, err := d.file.Read(ev)
		if err != nil || n < 4 {
			return
		}
		switch binary.LittleEndian.Uint32(ev) {
		case evOutput:
			// struct uhid_output_req: data[4096], size, rtype.
			size := int(binary.LittleEndian.Uint16(ev[4+dataMax:]))
			if size > dataMax || n < 4+dataMax+3 {
				continue
			}
			select {
			case d.reports <- append([]byte(nil), ev[4:4+size]...):
			case <-d.done:
				return
			}
		case evGetReport, evSetReport:
			// struct uhid_get_report_req / set_report: id first; answered
			// with an error (EIO), as nothing serves them.
			reply := evGetReportReply
			if binary.LittleEndian.Uint32(ev) == evSetReport {
				reply = evSetReportReply
			}
			r := make([]byte, eventSize)
			binary.LittleEndian.PutUint32(r[0:], uint32(reply))
			copy(r[4:8], ev[4:8])
			binary.LittleEndian.PutUint16(r[8:], 5)
			d.write(r)
		}
	}
}

func (d *Device) write(ev []byte) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	_, err := d.file.Write(ev)
	return err
}

// Reports gives the reports a program writes to the node, their number
// first as hidraw takes them; closed with the device.
func (d *Device) Reports() <-chan []byte { return d.reports }

// Send gives the program a report of the key, of ReportSize bytes.
func (d *Device) Send(report []byte) error {
	if len(report) != ReportSize {
		return errors.New("uhid: report size")
	}
	ev := make([]byte, eventSize)
	binary.LittleEndian.PutUint32(ev[0:], evInput2)
	binary.LittleEndian.PutUint16(ev[4:], uint16(len(report)))
	copy(ev[6:], report)
	return d.write(ev)
}

// Close removes the device from the kernel.
func (d *Device) Close() error {
	d.once.Do(func() {
		close(d.done)
		ev := make([]byte, eventSize)
		binary.LittleEndian.PutUint32(ev[0:], evDestroy)
		_ = d.write(ev)
		d.file.Close()
	})
	return nil
}

var _ io.Closer = (*Device)(nil)

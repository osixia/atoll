// Command osixia-atoll-usbvm-agent is the init of the USB system VM (ARCHITECTURE.md
// 11.6.1), started by package vminit. It reports to osixia-atoll-agent the USB
// devices the VM sees, over the virtio-serial port usbvm.Port, and
// redirects to the environments the devices osixia-atoll-agent asks for, over vsock
// (redirect.go).
package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/uevent"
	"github.com/osixia/atoll/agent/internal/usbdev"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/frame"
)

// The inventory is read again at each event of the kernel, and every
// rescanPeriod in case one was missed (every scanPeriod without them); it is
// sent when it changes, and at least every heartbeat so that osixia-atoll-agent
// knows the VM is alive. The jacks of an audio device, which the kernel
// tells of to ALSA only, are read every jackPeriod while there is one.
const (
	scanPeriod   = time.Second
	rescanPeriod = 30 * time.Second
	jackPeriod   = time.Second
	// settle gathers the events of a device that arrives, one per
	// interface and driver, into one reading.
	settle    = 150 * time.Millisecond
	heartbeat = 5 * time.Second
)

func main() {
	kernel := vminit.Start("osixia-atoll-usbvm-agent: ")
	go serveRedirects()
	go logKernel()
	go cards.follow()
	inventory := &latest{changed: make(chan struct{}, 1)}
	go scan(inventory)
	hello := &usbvmv1.VmMessage{Body: &usbvmv1.VmMessage_Hello{Hello: &usbvmv1.Hello{Kernel: kernel}}}
	for {
		if err := serve(hello, inventory); err != nil {
			log.Print(err)
		}
		time.Sleep(time.Second)
	}
}

// latest is the last complete inventory, which serve sends. Reading the
// devices can block: the kernel gives the strings of a device under the
// lock of its hub, which it holds while it tries a device that does not
// answer, some 15 s per attempt. The heartbeat then carries on with the
// previous inventory rather than falling silent, which would have
// osixia-atoll-agent destroy the VM, again at each start.
type latest struct {
	mu      sync.Mutex
	devices *usbvmv1.Devices
	// ups is what the UPS plugged in last told (upsReader).
	ups *usbvmv1.Ups
	err error
	// changed tells serve of each reading, without waiting.
	changed chan struct{}
}

func (l *latest) set(devices *usbvmv1.Devices, err error) {
	l.mu.Lock()
	if err == nil {
		l.devices = devices
	}
	l.err = err
	l.mu.Unlock()
	select {
	case l.changed <- struct{}{}:
	default:
	}
}

func (l *latest) setUPS(ups *usbvmv1.Ups) {
	l.mu.Lock()
	same := proto.Equal(l.ups, ups)
	l.ups = ups
	l.mu.Unlock()
	if same {
		return
	}
	select {
	case l.changed <- struct{}{}:
	default:
	}
}

func (l *latest) get() (*usbvmv1.Devices, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.devices == nil {
		return nil, l.err
	}
	return &usbvmv1.Devices{Devices: l.devices.Devices, Ups: l.ups}, l.err
}

// scan reads the inventory at each event of the kernel and every
// rescanPeriod, one reading at a time, for the whole life of the VM: it
// outlives the connections to osixia-atoll-agent. Between two readings, the jacks of
// the audio devices are read every jackPeriod.
func scan(l *latest) {
	events, err := uevent.Watch()
	if err != nil {
		log.Printf("events of the kernel: %v; devices read every second", err)
	}
	var found []*usbvmv1.Device
	var last time.Time
	ups := &upsReader{report: l.setUPS}
	timer := time.NewTimer(0)
	for {
		full := false
		select {
		case <-events:
			// The other events of the same device, then one reading.
			time.Sleep(settle)
			select {
			case <-events:
			default:
			}
			full = true
		case <-timer.C:
			full = events == nil || time.Since(last) >= rescanPeriod
		}
		var err error
		if full {
			var devices []*usbvmv1.Device
			if devices, err = usbdev.Scan("/sys"); err == nil {
				found = devices
			}
			last = time.Now()
		}
		// The jacks on a copy: the reading keeps what the devices declare.
		current := make([]*usbvmv1.Device, len(found))
		for i, d := range found {
			current[i] = proto.Clone(d).(*usbvmv1.Device)
		}
		withJacks(current)
		l.set(&usbvmv1.Devices{Devices: current}, err)
		if full && err == nil {
			ups.follow(found)
		}
		wait := rescanPeriod - time.Since(last)
		if events == nil {
			wait = scanPeriod
		}
		if hasAudio(found) {
			wait = min(wait, jackPeriod)
		}
		timer.Reset(max(wait, 0))
	}
}

// hasAudio tells whether one of devices plays or records sound.
func hasAudio(devices []*usbvmv1.Device) bool {
	for _, d := range devices {
		if d.Playback || d.Capture {
			return true
		}
	}
	return false
}

// serve opens the port, says hello and sends the inventory until a write
// fails, for instance when osixia-atoll-agent goes away. Until the first reading
// ends, the heartbeat carries an empty inventory, the truth of a VM that
// sees no device yet.
func serve(hello *usbvmv1.VmMessage, l *latest) error {
	port, err := vminit.OpenPort(usbvm.Port)
	if err != nil {
		return err
	}
	defer port.Close()
	if err := frame.Write(port, hello, usbvm.MaxFrame); err != nil {
		return err
	}
	var sent *usbvmv1.Devices
	last := time.Now()
	timer := time.NewTimer(heartbeat)
	defer timer.Stop()
	for {
		select {
		case <-l.changed:
		case <-timer.C:
		}
		current, err := l.get()
		if err != nil {
			return err
		}
		due := time.Since(last) >= heartbeat
		if current == nil {
			if !due {
				continue
			}
			current = &usbvmv1.Devices{}
		} else if sent != nil && proto.Equal(current, sent) && !due {
			continue
		}
		message := &usbvmv1.Devices{Devices: current.Devices, Ups: current.Ups, AvailableKib: availableKiB()}
		if err := frame.Write(port, &usbvmv1.VmMessage{Body: &usbvmv1.VmMessage_Devices{Devices: message}}, usbvm.MaxFrame); err != nil {
			return err
		}
		sent, last = current, time.Now()
		timer.Reset(heartbeat)
	}
}

// availableKiB is the memory the VM has left, 0 when unknown.
func availableKiB() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "MemAvailable:"); ok {
			var kib uint64
			if _, err := fmt.Sscanf(rest, "%d", &kib); err == nil {
				return kib
			}
		}
	}
	return 0
}

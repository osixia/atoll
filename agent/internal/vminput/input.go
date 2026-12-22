// Package vminput is the side, in a system VM, of the relay of the keyboards
// and mice of its devices to osixia-atoll-agent (ARCHITECTURE.md 11.6.1, 11.6.4): it
// announces each input device, with the device it belongs to, sends its
// events, and sets the lights osixia-atoll-agent sends back. The USB VM and the
// Bluetooth VM serve it alike; each tells the device of an input device.
package vminput

import (
	"encoding/binary"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/uevent"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// Codes of <linux/input-event-codes.h> that tell a keyboard from a mouse.
const (
	evSyn          = 0x00
	evKey          = 0x01
	evRel          = 0x02
	evAbs          = 0x03
	evLed          = 0x11
	absX           = 0x00
	absMTPositionX = 0x35
	btnTouch       = 0x14a
	propDirect     = 1
	synReport      = 0
	keyQ           = 16
	keyA           = 30
	relX           = 0
	relY           = 1
	btnLeft        = 0x110
	// eventSize is struct input_event on 64-bit kernels: a time of two
	// longs, then type, code and value.
	eventSize = 24
	// maxBatch bounds the events of a frame, synchronisation included.
	maxBatch = 64
)

// The input devices are looked for again at each event of the kernel for
// them, and every inputRescan in case one was missed; every inputScan
// without the events of the kernel.
const (
	inputScan   = time.Second
	inputRescan = 30 * time.Second
)

// inputEvents tells of the events of the kernel for the input devices, for
// the life of the agent, nil without them.
var inputEvents = sync.OnceValue(func() <-chan struct{} {
	events, err := uevent.Watch("input")
	if err != nil {
		log.Printf("input: events of the kernel: %v; looked for every second", err)
		return nil
	}
	return events
})

// input holds the Input stream being served: a new one ends the former.
var input struct {
	sync.Mutex
	stop func()
}

// maxFrame bounds a message of the stream: that of the USB VM, which
// osixia-atoll-agent reads the input of both VMs with (usbvm.MaxFrame).
const maxFrame = 64 << 10

// Identify tells the device an input device of sysfs, at the path its node
// resolves to, belongs to: its bus identifier for the USB VM, its address
// for the Bluetooth VM; false for one of another device.
type Identify func(target string, node string) (string, bool)

// Serve announces the keyboards and mice of the devices of the VM on stream,
// then sends their events, until a write fails or another stream replaces
// it.
func Serve(stream *os.File, identify Identify) { serve(stream, identify, false) }

// ServeExclusive is Serve, each input device held from every other reader
// of the kernel (EVIOCGRAB): the console, the magic keys, the compositor.
// osixia-atoll-agent reads so the keyboards and mice of the USB sockets the
// computer keeps on our ISO, which reach the session only once admitted
// (ARCHITECTURE.md 11.6.1). One it cannot hold is neither announced nor
// read.
func ServeExclusive(stream *os.File, identify Identify) { serve(stream, identify, true) }

// eviocgrab is EVIOCGRAB, _IOW('E', 0x90, int).
const eviocgrab = 0x40044590

func serve(stream *os.File, identify Identify, exclusive bool) {
	done := make(chan struct{})
	stop := sync.OnceFunc(func() { close(done); stream.Close() })
	input.Lock()
	if input.stop != nil {
		input.stop()
	}
	input.stop = stop
	input.Unlock()
	defer stop()

	var write sync.Mutex
	send := func(m *usbvmv1.InputMessage) bool {
		write.Lock()
		defer write.Unlock()
		if err := frame.Write(stream, m, maxFrame); err != nil {
			stop()
			return false
		}
		return true
	}
	// Reading an input device stops when the stream ends or the device
	// leaves.
	open := map[uint32]*os.File{}
	var openMu sync.Mutex
	defer func() {
		openMu.Lock()
		defer openMu.Unlock()
		for _, f := range open {
			f.Close()
		}
	}()
	// osixia-atoll-agent sends back the lights the session sets on an accepted
	// keyboard, set here on the keyboard itself.
	go func() {
		for {
			var l usbvmv1.InputLeds
			if err := frame.Read(stream, &l, maxFrame, nil); err != nil {
				stop()
				return
			}
			openMu.Lock()
			f := open[l.Id]
			openMu.Unlock()
			if f != nil && l.Leds <= 0b111 {
				if err := setLeds(f, l.Leds); err != nil {
					log.Printf("input %d: lights: %v", l.Id, err)
				}
			}
		}
	}()
	events := inputEvents()
	for {
		present := map[uint32]bool{}
		nodes, _ := filepath.Glob("/sys/class/input/event*")
		for _, node := range nodes {
			id, kind, busID, ok := classify(node, identify)
			if !ok {
				continue
			}
			present[id] = true
			if open[id] != nil {
				continue
			}
			f, err := os.OpenFile(filepath.Join("/dev/input", filepath.Base(node)), os.O_RDWR|unix.O_NONBLOCK, 0)
			if err != nil {
				log.Printf("input: %s: %v", node, err)
				continue
			}
			if exclusive {
				if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), eviocgrab, 1); errno != 0 {
					log.Printf("input: %s: not held: %v", node, errno)
					f.Close()
					continue
				}
			}
			device := &usbvmv1.InputDevice{Id: id, BusId: busID, Kind: kind}
			if kind == usbvmv1.InputKind_INPUT_KIND_TOUCH {
				device.Axes = axes(node, f)
			}
			if !send(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Device{Device: device}}) {
				f.Close()
				return
			}
			openMu.Lock()
			open[id] = f
			openMu.Unlock()
			go readEvents(id, f, send)
		}
		for id, f := range open {
			if !present[id] {
				f.Close()
				openMu.Lock()
				delete(open, id)
				openMu.Unlock()
				if !send(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Removed{Removed: &usbvmv1.InputRemoved{Id: id}}}) {
					return
				}
			}
		}
		wait := inputRescan
		if events == nil {
			wait = inputScan
		}
		select {
		case <-done:
			return
		case <-events:
		case <-time.After(wait):
		}
	}
}

// readEvents sends the events of the input device id, a batch at each
// synchronisation, until f closes.
func readEvents(id uint32, f *os.File, send func(*usbvmv1.InputMessage) bool) {
	buf := make([]byte, eventSize*maxBatch)
	batch := &usbvmv1.InputEvents{Id: id}
	for {
		n, err := f.Read(buf)
		if err != nil {
			if err != io.EOF && !strings.Contains(err.Error(), "file already closed") {
				log.Printf("input %d: %v", id, err)
			}
			return
		}
		for off := 0; off+eventSize <= n; off += eventSize {
			e := &usbvmv1.InputEvent{
				Type:  uint32(binary.LittleEndian.Uint16(buf[off+16:])),
				Code:  uint32(binary.LittleEndian.Uint16(buf[off+18:])),
				Value: int32(binary.LittleEndian.Uint32(buf[off+20:])),
			}
			batch.Events = append(batch.Events, e)
			if e.Type == evSyn && e.Code == synReport || len(batch.Events) == maxBatch {
				if !send(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Events{Events: proto.Clone(batch).(*usbvmv1.InputEvents)}}) {
					return
				}
				batch.Events = batch.Events[:0]
			}
		}
	}
}

// classify tells what the input device of node is, by its capabilities, and
// the device it belongs to; false for another device, or one of no
// interest.
func classify(node string, identify Identify) (id uint32, kind usbvmv1.InputKind, busID string, ok bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(filepath.Base(node), "event"), 10, 32)
	if err != nil {
		return 0, 0, "", false
	}
	target, err := filepath.EvalSymlinks(node)
	if err != nil {
		return 0, 0, "", false
	}
	if busID, ok = identify(target, node); !ok {
		return 0, 0, "", false
	}
	caps := filepath.Join(node, "device", "capabilities")
	ev, key, rel := bitmap(filepath.Join(caps, "ev")), bitmap(filepath.Join(caps, "key")), bitmap(filepath.Join(caps, "rel"))
	switch {
	case ev.Bit(evKey) == 1 && key.Bit(keyA) == 1 && key.Bit(keyQ) == 1:
		kind = usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	case ev.Bit(evRel) == 1 && rel.Bit(relX) == 1 && rel.Bit(relY) == 1 && key.Bit(btnLeft) == 1:
		kind = usbvmv1.InputKind_INPUT_KIND_MOUSE
	case ev.Bit(evAbs) == 1 && key.Bit(btnTouch) == 1 && bitmap(filepath.Join(node, "device", "properties")).Bit(propDirect) == 1 &&
		(abs(node).Bit(absMTPositionX) == 1 || abs(node).Bit(absX) == 1):
		kind = usbvmv1.InputKind_INPUT_KIND_TOUCH
	default:
		return 0, 0, "", false
	}
	return uint32(n), kind, busID, true
}

// bitmap reads a capability bitmap of sysfs: hexadecimal words, the most
// significant first.
func bitmap(path string) *big.Int {
	b, _ := os.ReadFile(path)
	v := new(big.Int)
	for _, word := range strings.Fields(string(b)) {
		w, _ := strconv.ParseUint(word, 16, 64)
		v.Lsh(v, 64).Or(v, new(big.Int).SetUint64(w))
	}
	return v
}

// touchAxes are the absolute axes of a touch screen osixia-atoll-agent accepts.
var touchAxes = []uint32{0x00, 0x01, 0x18, 0x2f, 0x30, 0x35, 0x36, 0x39, 0x3a}

func abs(node string) *big.Int {
	return bitmap(filepath.Join(node, "device", "capabilities", "abs"))
}

// axes reads the ranges of the absolute axes of the touch screen f
// (EVIOCGABS).
func axes(node string, f *os.File) []*usbvmv1.AbsAxis {
	declared := abs(node)
	var list []*usbvmv1.AbsAxis
	for _, code := range touchAxes {
		if declared.Bit(int(code)) == 0 {
			continue
		}
		var info struct{ value, min, max, fuzz, flat, resolution int32 }
		request := uintptr(0x80184540 + code) // _IOR('E', 0x40 + code, struct input_absinfo)
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), request, uintptr(unsafe.Pointer(&info))); errno != 0 {
			continue
		}
		list = append(list, &usbvmv1.AbsAxis{Code: code, Min: info.min, Max: info.max, Resolution: info.resolution})
	}
	return list
}

// setLeds sets on the keyboard f the lights the session set on it: Num
// Lock, Caps Lock, Scroll Lock.
func setLeds(f *os.File, leds uint32) error {
	buf := make([]byte, 4*eventSize)
	for led := range 3 {
		binary.LittleEndian.PutUint16(buf[led*eventSize+16:], evLed)
		binary.LittleEndian.PutUint16(buf[led*eventSize+18:], uint16(led))
		binary.LittleEndian.PutUint32(buf[led*eventSize+20:], leds>>led&1)
	}
	_, err := f.Write(buf) // the last event, all zero, is the synchronisation
	return err
}

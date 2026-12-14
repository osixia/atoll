package usbvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Requests and codes of <linux/uinput.h> and <linux/input-event-codes.h>.
const (
	uiDevCreate  = 0x5501
	uiDevSetup   = 0x405c5503 // _IOW('U', 3, struct uinput_setup)
	uiAbsSetup   = 0x401c5504 // _IOW('U', 4, struct uinput_abs_setup)
	uiSetEvBit   = 0x40045564
	uiSetKeyBit  = 0x40045565
	uiSetRelBit  = 0x40045566
	uiSetAbsBit  = 0x40045567
	uiSetLedBit  = 0x40045569
	uiSetPropBit = 0x4004556e
	busVirtual   = 0x06
	evSyn        = 0x00
	evKey        = 0x01
	evRel        = 0x02
	evAbs        = 0x03
	evLed        = 0x11
	synReport    = 0
	keyEsc       = 1
	keyMicMute   = 248
	btnLeft      = 0x110
	btnTask      = 0x117
	btnToolFing  = 0x145
	btnTouch     = 0x14a
	absMTTracker = 0x39
	propDirect   = 1
	maxLed       = 2 // Num Lock, Caps Lock, Scroll Lock
	maxRelative  = 10000
	inputEventSz = 24
)

// mouseAxes are the relative axes of a mouse: X, Y, wheels and their high
// resolution.
var mouseAxes = []uint32{0, 1, 6, 8, 11, 12}

// touchAxes are the absolute axes a touch screen may have: X, Y and
// pressure, and those of each touch, with its slot and tracking number.
var touchAxes = []uint32{0x00, 0x01, 0x18, 0x2f, 0x30, 0x35, 0x36, absMTTracker, 0x3a}

// uinputSetup is struct uinput_setup.
type uinputSetup struct {
	bustype, vendor, product, version uint16
	name                              [80]byte
	ffEffectsMax                      uint32
}

// uinputAbsSetup is struct uinput_abs_setup.
type uinputAbsSetup struct {
	code, _                                 uint16
	value, min, max, fuzz, flat, resolution int32
}

// virtualInput is an input device of the host that replays the checked
// events of an input device of the VM, with only the capabilities of its
// kind: the keys and lights of a keyboard, the buttons and axes of a mouse,
// or the touches of a touch screen within its axes.
type virtualInput struct {
	f    *os.File
	kind usbvmv1.InputKind
	axes []*usbvmv1.AbsAxis
}

// newVirtualInput creates the device; leds receives the lights the session
// sets on a keyboard, until the device is closed.
func newVirtualInput(kind usbvmv1.InputKind, axes []*usbvmv1.AbsAxis, leds func(uint32)) (*virtualInput, error) {
	f, err := os.OpenFile("/dev/uinput", os.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fd := f.Fd()
	ioctl := func(request, arg uintptr) error {
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, request, arg); errno != 0 {
			return errno
		}
		return nil
	}
	name := "Osixia Atoll keyboard"
	errs := []error{ioctl(uiSetEvBit, evKey)}
	switch kind {
	case usbvmv1.InputKind_INPUT_KIND_KEYBOARD:
		for code := uintptr(keyEsc); code <= keyMicMute; code++ {
			errs = append(errs, ioctl(uiSetKeyBit, code))
		}
		errs = append(errs, ioctl(uiSetEvBit, evLed))
		for led := uintptr(0); led <= maxLed; led++ {
			errs = append(errs, ioctl(uiSetLedBit, led))
		}
	case usbvmv1.InputKind_INPUT_KIND_MOUSE:
		name = "Osixia Atoll mouse"
		for code := uintptr(btnLeft); code <= btnTask; code++ {
			errs = append(errs, ioctl(uiSetKeyBit, code))
		}
		errs = append(errs, ioctl(uiSetEvBit, evRel))
		for _, axis := range mouseAxes {
			errs = append(errs, ioctl(uiSetRelBit, uintptr(axis)))
		}
	case usbvmv1.InputKind_INPUT_KIND_TOUCH:
		name = "Osixia Atoll touch screen"
		errs = append(errs, ioctl(uiSetKeyBit, btnTouch), ioctl(uiSetKeyBit, btnToolFing), ioctl(uiSetEvBit, evAbs), ioctl(uiSetPropBit, propDirect))
		for _, a := range axes {
			setup := uinputAbsSetup{code: uint16(a.Code), min: a.Min, max: a.Max, resolution: a.Resolution}
			errs = append(errs, ioctl(uiSetAbsBit, uintptr(a.Code)), ioctl(uiAbsSetup, uintptr(unsafe.Pointer(&setup))))
		}
	default:
		f.Close()
		return nil, errors.New("unknown kind")
	}
	setup := uinputSetup{bustype: busVirtual}
	copy(setup.name[:], name)
	errs = append(errs, ioctl(uiDevSetup, uintptr(unsafe.Pointer(&setup))), ioctl(uiDevCreate, 0))
	if err := errors.Join(errs...); err != nil {
		f.Close()
		return nil, fmt.Errorf("uinput: %w", err)
	}
	v := &virtualInput{f: f, kind: kind, axes: axes}
	if kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD && leds != nil {
		go v.readLeds(leds)
	}
	return v, nil
}

// readLeds reads the lights the session sets on the device, until it is
// closed.
func (v *virtualInput) readLeds(leds func(uint32)) {
	buf := make([]byte, inputEventSz*16)
	var state uint32
	for {
		n, err := v.f.Read(buf)
		if err != nil {
			return
		}
		for off := 0; off+inputEventSz <= n; off += inputEventSz {
			typ, code := binary.LittleEndian.Uint16(buf[off+16:]), binary.LittleEndian.Uint16(buf[off+18:])
			value := int32(binary.LittleEndian.Uint32(buf[off+20:]))
			if typ != evLed || code > maxLed {
				continue
			}
			if value != 0 {
				state |= 1 << code
			} else {
				state &^= 1 << code
			}
			leds(state)
		}
	}
}

// ValidAxes checks the absolute axes a touch screen of the VM declares:
// known axes, at most once each, positions of a bounded range.
func ValidAxes(axes []*usbvmv1.AbsAxis) bool {
	if len(axes) == 0 || len(axes) > len(touchAxes) {
		return false
	}
	seen := map[uint32]bool{}
	position := false
	for _, a := range axes {
		if a == nil || !slices.Contains(touchAxes, a.Code) || seen[a.Code] || a.Min >= a.Max ||
			a.Min < -(1<<24) || a.Max > 1<<24 || a.Resolution < 0 || a.Resolution > 1<<16 {
			return false
		}
		seen[a.Code] = true
		position = position || a.Code == 0x35 || a.Code == 0x00
	}
	return position
}

// allowed tells whether the event e fits the capabilities of the device.
func (v *virtualInput) allowed(e *usbvmv1.InputEvent) bool {
	switch e.Type {
	case evSyn:
		return e.Code == synReport
	case evKey:
		if e.Value < 0 || e.Value > 2 {
			return false
		}
		switch v.kind {
		case usbvmv1.InputKind_INPUT_KIND_KEYBOARD:
			return e.Code >= keyEsc && e.Code <= keyMicMute
		case usbvmv1.InputKind_INPUT_KIND_TOUCH:
			return e.Code == btnTouch || e.Code == btnToolFing
		}
		return e.Code >= btnLeft && e.Code <= btnTask
	case evRel:
		return v.kind == usbvmv1.InputKind_INPUT_KIND_MOUSE && e.Value >= -maxRelative && e.Value <= maxRelative &&
			slices.Contains(mouseAxes, e.Code)
	case evAbs:
		if v.kind != usbvmv1.InputKind_INPUT_KIND_TOUCH {
			return false
		}
		i := slices.IndexFunc(v.axes, func(a *usbvmv1.AbsAxis) bool { return a.Code == e.Code })
		// A touch that ends has no tracking number.
		return i >= 0 && (e.Value >= v.axes[i].Min && e.Value <= v.axes[i].Max || e.Code == absMTTracker && e.Value == -1)
	}
	return false
}

// replay writes the events that fit the device; the kernel stamps them.
func (v *virtualInput) replay(events []*usbvmv1.InputEvent) error {
	buf := make([]byte, 0, len(events)*inputEventSz)
	for _, e := range events {
		if !v.allowed(e) {
			continue
		}
		var raw [inputEventSz]byte
		binary.LittleEndian.PutUint16(raw[16:], uint16(e.Type))
		binary.LittleEndian.PutUint16(raw[18:], uint16(e.Code))
		binary.LittleEndian.PutUint32(raw[20:], uint32(e.Value))
		buf = append(buf, raw[:]...)
	}
	if len(buf) == 0 {
		return nil
	}
	_, err := v.f.Write(buf)
	return err
}

func (v *virtualInput) close() { v.f.Close() }

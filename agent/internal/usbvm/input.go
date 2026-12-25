package usbvm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Bounds of the input the VM sends (cmd/osixia-atoll-usbvm-agent/input.go).
const (
	maxInputs     = 64
	maxInputID    = 1 << 16
	maxInputBatch = 64
	inputRetry    = time.Second
)

// replayer replays the events of an input device of the VM on the host:
// a virtualInput, or a fake in the tests.
type replayer interface {
	replay([]*usbvmv1.InputEvent) error
	close()
}

// inputDevice is an input device of the VM and its replay on the host, nil
// until it is accepted.
type inputDevice struct {
	busID  string
	kind   usbvmv1.InputKind
	axes   []*usbvmv1.AbsAxis
	replay replayer
	used   bool
}

// admission is whether the keyboards and mice of a USB device of the VM
// reach the host (ARCHITECTURE.md 11.6.1): a keyboard present when
// osixia-atoll-agent starts may pass (BootAdmits or FirstKeyboard), one plugged in again
// while the computer is locked too when the person retained it
// (LockAdmits, ARCHITECTURE.md 11.1.3), one plugged in later waits until the
// person accepts it, with a device already accepted or by typing on it the
// code the screen shows (keycode.go), and the mice of the same device wait
// with it, so that it cannot click to accept itself. A mouse alone is
// accepted: it cannot type a command; unless it is near a keyboard that
// waits (pointerHeld).
type admission struct {
	// identity is the declared identity of the device, to forget the
	// admission of a device another replaces.
	identity          string
	accepted, refused bool
	// unlockOnly tells that it was accepted, by a click or its code, before
	// the space opened or while the computer was locked: it serves only to
	// open or unlock, and waits again once both are done (IsletsLocked,
	// ARCHITECTURE.md 11.6.1).
	unlockOnly bool
	// told: its audit line is written (auditAdmitted).
	told bool
	// code is the code that accepts it, typed what its keyboard typed of
	// it, failures the wrong codes.
	code     string
	typed    []byte
	failures int
}

func identity(d *usbvmv1.Device) string {
	return fmt.Sprintf("%04x:%04x:%s", d.VendorId, d.ProductId, d.Serial)
}

// model is the make and model of an identity, without its serial number,
// for the logs.
func model(identity string) string {
	if len(identity) >= 9 {
		return identity[:9]
	}
	return identity
}

// inputState is the state of the input of the device busID. The caller
// holds m.mu.
func (m *Manager) inputState(busID string) agentv1.InputState {
	// Never offer a security key as a keyboard to approve.
	if m.seenKeys[busID] {
		return agentv1.InputState_INPUT_STATE_UNSPECIFIED
	}
	has, keyboard := false, false
	for _, in := range m.inputs {
		if in.busID == busID {
			has = true
			keyboard = keyboard || in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD
		}
	}
	a := m.admission(busID)
	switch {
	case !has || a == nil || !m.passes().Typing:
		return agentv1.InputState_INPUT_STATE_UNSPECIFIED
	// The keyboard of a device for an islet waits for good, whatever the
	// answers: it never types on the host.
	case keyboard && m.forIslet(busID):
		return agentv1.InputState_INPUT_STATE_WAITING
	case a.refused:
		return agentv1.InputState_INPUT_STATE_REFUSED
	case !keyboard || a.accepted && !m.takenBack(a):
		return agentv1.InputState_INPUT_STATE_ACCEPTED
	}
	return agentv1.InputState_INPUT_STATE_WAITING
}

// takenBack tells that the keyboard a, accepted to open or unlock only,
// waits again: the space is open and the computer unlocked. Read at each
// question, so that nothing is missed between the opening and its news.
// The caller holds m.mu.
func (m *Manager) takenBack(a *admission) bool {
	return a.unlockOnly && (m.IsletsLocked == nil || !m.IsletsLocked())
}

// pointerNear is how close in time a pointer and a keyboard that come
// together are, for pointerHeld: a dock or a trapped gadget presents them
// within a second or two.
const pointerNear = 5 * time.Second

// appearance is when a device came, zero when it was found while the
// inventory of its VM settled.
type appearance struct {
	identity string
	at       time.Time
}

// pointerHeld tells whether the pointers (mice, touch screens) of the device
// busID, which has no keyboard, wait with a keyboard that waits or was
// refused, so that a gadget that holds a hub cannot click to accept its own
// keyboard (ARCHITECTURE.md 11.6.1): a keyboard that may be behind the same
// port of the computer, under the same hub (samePort), or one that came within pointerNear of it.
// A device found while the inventory settles, at the start or after the VM
// restarted, came at no time: a built-in touch screen is not held by a
// keyboard plugged in elsewhere. A keyboard for an islet, never accepted,
// holds none. The caller holds m.mu.
func (m *Manager) pointerHeld(busID string) bool {
	if m.hasKeyboard(busID) {
		return false
	}
	at := m.appeared[busID].at
	for _, in := range m.inputs {
		k := in.busID
		if k == busID || in.kind != usbvmv1.InputKind_INPUT_KIND_KEYBOARD || !m.samePort(k, busID) && !near(at, m.appeared[k].at) || m.forIslet(k) {
			continue
		}
		if s := m.inputState(k); s == agentv1.InputState_INPUT_STATE_WAITING || s == agentv1.InputState_INPUT_STATE_REFUSED {
			return true
		}
	}
	return false
}

// superSpeed is the speed of USB 3, in kbit/s: a device at least as fast is
// on the other side of its socket than the slower ones.
const superSpeed = 5_000_000

// samePort tells whether two devices are, or may be, behind the same port
// of the computer, so under the same hub: a hub of the computer itself has
// none of its own in a bus identifier ("1-2" and "1-3" are not). A USB 3
// socket has two ports, on two buses, one for each speed, and a hub behind
// it is on both ("1-3.2" and "2-3.1"). Which two go together is not known
// here: the kernel links them (peer) by what the firmware of the computer
// says, which the VM does not have, or else by their number, often wrong.
// So a device at the speed of USB 3 may be behind the socket of any slower
// one: no ordinary keyboard nor mouse is that fast. The caller holds m.mu.
func (m *Manager) samePort(a, b string) bool {
	ra, _, _ := strings.Cut(a, ".")
	rb, _, _ := strings.Cut(b, ".")
	return ra == rb || m.fast(a) != m.fast(b)
}

// fast tells whether the device busID runs at the speed of USB 3 or more.
// The caller holds m.mu.
func (m *Manager) fast(busID string) bool {
	return slices.ContainsFunc(m.devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && d.SpeedKbps >= superSpeed })
}

// near tells whether two devices came within pointerNear of each other.
func near(a, b time.Time) bool {
	return !a.IsZero() && !b.IsZero() && a.Sub(b) <= pointerNear && b.Sub(a) <= pointerNear
}

// appear notes when the devices present came, for pointerHeld: at no time
// while the inventory of the VM settles, as for the start (admit). The
// caller holds m.mu.
func (m *Manager) appear(present map[string]string, now time.Time) {
	if !m.settled && !m.settleStart.IsZero() && (now.Sub(m.settleChanged) >= bootCalm || now.Sub(m.settleStart) >= bootLimit) {
		m.settled = true
	}
	changed := len(present) != len(m.appeared)
	for busID, id := range present {
		changed = changed || m.appeared[busID].identity != id
	}
	if !m.settled {
		if m.settleStart.IsZero() {
			m.settleStart, m.settleChanged = now, now
		}
		if changed {
			m.settleChanged = now
		}
	}
	for busID := range m.appeared {
		if _, ok := present[busID]; !ok {
			delete(m.appeared, busID)
		}
	}
	for busID, id := range present {
		if m.appeared[busID].identity == id {
			continue
		}
		if m.appeared == nil {
			m.appeared = map[string]appearance{}
		}
		a := appearance{identity: id}
		if m.settled {
			a.at = now
		}
		m.appeared[busID] = a
	}
}

// acceptNow accepts the keyboard of a, to open or unlock only when the
// space is not open or the computer is locked; its code is drawn again
// when it waits again. The caller holds m.mu.
func (m *Manager) acceptNow(a *admission) {
	a.accepted, a.refused, a.code, a.typed, a.failures = true, false, "", nil, 0
	a.told = true
	a.unlockOnly = m.IsletsLocked != nil && m.IsletsLocked()
}

// islet functions are those that make a device go to an islet rather than
// serve the host, as osixia-atoll-ui sorts them: printer, storage, smartcard, video,
// audio and video. Vendor functions do not count: many plain keyboards
// have one.
var isletFunctions = []uint32{0x07, 0x08, 0x0b, 0x0e, 0x10}

// forIslet reports whether the device busID has an islet function, such as
// a security key, a stick or a smartcard reader that also declares a
// keyboard: that keyboard never types on the host, without question, at the
// start as later, and the device goes whole to an islet (ARCHITECTURE.md
// 11.6.1). A device the agent does not know is not one. The caller holds
// m.mu.
func (m *Manager) forIslet(busID string) bool {
	// A FIDO key can expose only HID interfaces, without a smartcard
	// reader. Keep its keyboard blocked until unplugged (noteKeys).
	if m.seenKeys[busID] {
		return true
	}
	for _, d := range m.devices {
		if d.BusId == busID {
			return slices.Contains(isletFunctions, d.DeviceClass) || slices.ContainsFunc(d.Interfaces, func(i *usbvmv1.Interface) bool {
				return slices.Contains(isletFunctions, i.Class)
			})
		}
	}
	return false
}

// admission is that of the device busID, decided once the inventory lists it:
// the VM may announce an input device before. The caller holds m.mu.
func (m *Manager) admission(busID string) *admission {
	if a := m.admissions[busID]; a != nil {
		return a
	}
	for _, d := range m.devices {
		if d.BusId == busID {
			if m.admissions == nil {
				m.admissions = map[string]*admission{}
			}
			atStart := m.boot[busID] == identity(d)
			a := &admission{identity: identity(d), accepted: atStart && (m.BootAdmits == nil || m.BootAdmits(identity(d))) ||
				!atStart && m.LockAdmits != nil && m.LockAdmits(identity(d))}
			m.admissions[busID] = a
			return a
		}
	}
	return nil
}

// Accept accepts the keyboard ref (agentipc.USBRef) that waits, or that the person refused
// and accepts after all: its keys and its mice reach the host. The answer
// comes from a device already accepted, never from the keyboard itself.
func (m *Manager) Accept(ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, err := m.same(ref)
	if err != nil {
		return err
	}
	if m.forIslet(busID) {
		return errors.New("Ce périphérique ne sert que dans un îlot.")
	}
	if s := m.inputState(busID); s != agentv1.InputState_INPUT_STATE_WAITING && s != agentv1.InputState_INPUT_STATE_REFUSED {
		return errors.New("Ce clavier n’attend plus votre accord.")
	}
	m.acceptNow(m.admissions[busID])
	log.Printf("usbvm: keyboard %s accepted (to open or unlock only: %t)", busID, m.admissions[busID].unlockOnly)
	m.audit(busID, mdmjournal.TargetComputer, mdmjournal.DeviceUsed, mdmjournal.ReasonPerson)
	return nil
}

// Refuse refuses the keyboard ref that waits, or stops one accepted: it
// types nothing, and is no longer asked about, until the person accepts it
// after all, by a click or its code, or plugs it in again.
func (m *Manager) Refuse(ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, err := m.same(ref)
	if err != nil {
		return err
	}
	if m.forIslet(busID) {
		return errors.New("Ce périphérique ne sert que dans un îlot.")
	}
	if s := m.inputState(busID); s != agentv1.InputState_INPUT_STATE_WAITING && (s != agentv1.InputState_INPUT_STATE_ACCEPTED || !m.hasKeyboard(busID)) {
		return errors.New("Ce clavier n’attend plus votre accord.")
	}
	a := m.admissions[busID]
	decision := mdmjournal.DeviceRefused
	if a.accepted {
		decision = mdmjournal.DeviceRemoved
	}
	m.audit(busID, mdmjournal.TargetComputer, decision, mdmjournal.ReasonPerson)
	a.accepted, a.refused, a.unlockOnly, a.code, a.typed = false, true, false, "", nil
	// Stopped, its keyboard leaves the session: no more keys, nor lights.
	for _, in := range m.inputs {
		if in.busID == busID {
			in.close()
		}
	}
	log.Printf("usbvm: keyboard %s refused", busID)
	return nil
}

// The devices present when osixia-atoll-agent starts are those of the VM once its
// inventory settles: bootCalm without change, bootLimit at most after the
// first inventory. The VM finds its devices one after the other while it
// starts: the built-in Bluetooth adapter came a second after the first
// inventory and was refused as plugged in later (9 novembre 2026). The
// host decides, whatever the VM says: a device plugged in within these few
// seconds counts as present at the start (ARCHITECTURE.md 11.6.1).
const (
	bootCalm  = 2 * time.Second
	bootLimit = 15 * time.Second
)

// admit notes the devices present when osixia-atoll-agent starts, once its first
// inventories settle, and forgets the admission of the devices that left or
// that another replaces. The caller holds m.mu.
func (m *Manager) admit(devices []*usbvmv1.Device) {
	present := map[string]string{}
	for _, d := range devices {
		present[d.BusId] = identity(d)
	}
	now := time.Now()
	if m.now != nil {
		now = m.now()
	}
	m.appear(present, now)
	// Settled before this inventory: its news comes later than the start.
	if !m.bootFixed && !m.bootStart.IsZero() && (now.Sub(m.bootChanged) >= bootCalm || now.Sub(m.bootStart) >= bootLimit) {
		m.bootFixed = true
	}
	if !m.bootFixed {
		if m.bootStart.IsZero() {
			m.bootStart, m.bootChanged = now, now
		}
		if m.boot == nil || !maps.Equal(m.boot, present) {
			m.boot, m.bootChanged = present, now
		}
	}
	// A device present at the start that leaves is no longer: plugged in
	// again, it is asked about.
	for busID, id := range m.boot {
		if present[busID] != id {
			// Told for the diagnosis of an adapter that the VM presents
			// again while it starts (its make and model, never its serial).
			if present[busID] == "" {
				log.Printf("usbvm: %s (%s) left the devices present at the start", busID, model(id))
			} else {
				log.Printf("usbvm: %s changed since the start (%s, then %s)", busID, model(present[busID]), model(id))
			}
			delete(m.boot, busID)
		}
	}
	for busID, a := range m.admissions {
		if present[busID] != a.identity {
			delete(m.admissions, busID)
		}
	}
	m.retainedAtStart.Store(m.retainedPresent())
	// The input stream can precede the inventory.
	m.firstKeyboards()
	m.auditKeyboards()
	m.stopRefused()
}

// firstKeyboards considers the keyboards present for the exception of the
// first one, until it is consumed. The caller holds m.mu.
func (m *Manager) firstKeyboards() {
	for _, d := range m.devices {
		if m.FirstKeyboard != nil && m.hasKeyboard(d.BusId) {
			m.considerFirstKeyboard(d.BusId)
		}
	}
}

// retainedPresent tells whether a device retained and present at the start
// is here, and may serve. The caller holds m.mu.
func (m *Manager) retainedPresent() bool {
	for _, d := range m.devices {
		if m.boot[d.BusId] == identity(d) && m.BootAdmits != nil && m.BootAdmits(identity(d)) && !m.forIslet(d.BusId) {
			return true
		}
	}
	return false
}

// RetainedAtStart tells, without waiting, whether a device retained and
// present at the start is here, for the OtherKeyboard of the other side of
// the USB.
func (m *Manager) RetainedAtStart() bool { return m != nil && m.retainedAtStart.Load() }

// considerFirstKeyboard runs when both streams identify a host keyboard.
// Consume the exception even when the keyboard is already trusted. Neither
// unplugging it nor restarting the VM gives another one a turn. Held under mu.
func (m *Manager) considerFirstKeyboard(busID string) {
	if m.FirstKeyboard == nil || m.forIslet(busID) {
		return
	}
	a := m.admission(busID)
	if a == nil || m.OwnKeyboard != nil && m.OwnKeyboard() {
		return
	}
	allow := m.FirstKeyboard
	m.FirstKeyboard = nil
	if a.refused || !allow() || m.BluetoothVM != nil && m.BluetoothVM.KeyboardAvailable() || m.OtherKeyboard != nil && m.OtherKeyboard() {
		return
	}
	// Only a usable retained keyboard can take precedence, even if its
	// input announcement arrives last in the same inventory.
	for _, d := range m.devices {
		if d.BusId != busID && m.boot[d.BusId] == identity(d) && m.BootAdmits != nil && m.BootAdmits(identity(d)) && !m.forIslet(d.BusId) {
			return
		}
	}
	a.accepted = true
}

// relayInput reads the input of the VM until ctx ends, opening the stream
// again when it fails.
func (m *Manager) relayInput(ctx context.Context) {
	for ctx.Err() == nil {
		if err := m.readInput(ctx); err != nil && ctx.Err() == nil {
			log.Printf("usbvm: input: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(inputRetry):
		}
	}
}

func (m *Manager) readInput(ctx context.Context) error {
	m.mu.Lock()
	cid := m.cid
	m.mu.Unlock()
	vm, err := dialVM(cid, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Input{Input: &usbvmv1.Input{}}})
	if err != nil {
		return err
	}
	return m.readInputFrom(ctx, vm)
}

// readInputFrom reads the input messages of stream until it fails or ctx
// ends: those of the VM, or of the sockets the computer keeps (RunKept).
func (m *Manager) readInputFrom(ctx context.Context, vm *os.File) error {
	defer vm.Close()
	stop := context.AfterFunc(ctx, func() { vm.Close() })
	defer stop()
	m.mu.Lock()
	m.inputStream = vm
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.inputStream = nil
		m.mu.Unlock()
	}()
	defer m.closeInputs()
	for {
		var msg usbvmv1.InputMessage
		if err := frame.Read(vm, &msg, MaxFrame, nil); err != nil {
			return err
		}
		if err := m.input(&msg); err != nil {
			return err
		}
	}
}

// input handles a message of the VM; an invalid one ends the stream. An
// input device is replayed on the host once accepted only: the session
// never sees a device that waits, nor sets its lights.
func (m *Manager) input(msg *usbvmv1.InputMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch body := msg.Body.(type) {
	case *usbvmv1.InputMessage_Device:
		d := body.Device
		switch {
		case d.Id >= maxInputID || !ValidBusID(d.BusId) || len(m.inputs) >= maxInputs:
			return errors.New("invalid input device")
		case d.Kind == usbvmv1.InputKind_INPUT_KIND_TOUCH:
			if !ValidAxes(d.Axes) {
				return errors.New("invalid touch screen")
			}
		case d.Kind != usbvmv1.InputKind_INPUT_KIND_KEYBOARD && d.Kind != usbvmv1.InputKind_INPUT_KIND_MOUSE:
			return errors.New("invalid input device")
		}
		if old := m.inputs[d.Id]; old != nil {
			old.close()
		}
		if m.inputs == nil {
			m.inputs = map[uint32]*inputDevice{}
		}
		m.inputs[d.Id] = &inputDevice{busID: d.BusId, kind: d.Kind, axes: d.Axes}
		if d.Kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD {
			m.considerFirstKeyboard(d.BusId)
			m.auditAdmitted(d.BusId)
			m.stopRefused()
		}
		log.Printf("usbvm: %s: %s, %s (held by a keyboard near it: %t)", d.BusId, d.Kind, m.inputState(d.BusId), m.pointerHeld(d.BusId))
	case *usbvmv1.InputMessage_Removed:
		if in := m.inputs[body.Removed.Id]; in != nil {
			in.close()
			delete(m.inputs, body.Removed.Id)
		}
	case *usbvmv1.InputMessage_Events:
		e := body.Events
		if len(e.Events) > maxInputBatch {
			return errors.New("too many events")
		}
		in := m.inputs[e.Id]
		if in == nil {
			return nil
		}
		keyboard := in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD
		held := !keyboard && m.pointerHeld(in.busID)
		if held || m.inputState(in.busID) != agentv1.InputState_INPUT_STATE_ACCEPTED {
			if keyboard {
				m.typed(in.busID, e.Events)
			}
			// It served until now: its release would never reach the host.
			m.stop(in)
			return nil
		}
		if in.replay == nil {
			newInput := m.newInput
			if newInput == nil {
				newInput = func(kind usbvmv1.InputKind, axes []*usbvmv1.AbsAxis, leds func(uint32)) (replayer, error) {
					return newVirtualInput(kind, axes, leds)
				}
			}
			id := e.Id
			r, err := newInput(in.kind, in.axes, func(leds uint32) { m.sendLeds(id, leds) })
			if err != nil {
				log.Printf("usbvm: input %d: %v", e.Id, err)
				return nil
			}
			in.replay = r
			m.auditAdmitted(in.busID)
		}
		// Typing the opening code must not consume the first use in session.
		if !in.used && m.Used != nil && (m.IsletsLocked == nil || !m.IsletsLocked()) {
			for _, d := range m.devices {
				if d.BusId == in.busID {
					used, id, name, keyboard := m.Used, identity(d), strings.TrimSpace(d.Manufacturer+" "+d.Product), in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD
					in.used = true
					go used(id, name, keyboard)
				}
			}
		}
		if err := in.replay.replay(e.Events); err != nil {
			log.Printf("usbvm: input %d: %v", e.Id, err)
		}
	default:
		return errors.New("empty input message")
	}
	return nil
}

// sendLeds sends to the VM the lights the session set on the keyboard id,
// accepted: a keyboard that waits, or was refused, never gets them, a
// program of the session could tell it its code with them.
func (m *Manager) sendLeds(id, leds uint32) {
	m.mu.Lock()
	in, stream := m.inputs[id], m.inputStream
	accepted := in != nil && m.inputState(in.busID) == agentv1.InputState_INPUT_STATE_ACCEPTED
	m.mu.Unlock()
	if !accepted || stream == nil {
		return
	}
	m.inputWrite.Lock()
	defer m.inputWrite.Unlock()
	if err := frame.Write(stream, &usbvmv1.InputLeds{Id: id, Leds: leds & 0b111}, MaxFrame); err != nil {
		log.Printf("usbvm: lights of %d: %v", id, err)
	}
}

// stop takes in, which no longer passes, away from the session, so that no
// key nor button stays pressed; it comes back once its keyboard, or the one
// near it, is accepted. The caller holds m.mu.
func (m *Manager) stop(in *inputDevice) {
	if in.replay == nil {
		return
	}
	in.close()
	log.Printf("usbvm: %s: %s no longer passes", in.busID, in.kind)
}

// stopRefused stops every input device that no longer passes, without
// waiting for its next event, which it may never send: a keyboard accepted
// to open or unlock only once both are done, a pointer near a keyboard that
// came. The caller holds m.mu.
func (m *Manager) stopRefused() {
	for _, in := range m.inputs {
		if in.replay != nil && (m.inputState(in.busID) != agentv1.InputState_INPUT_STATE_ACCEPTED || in.kind != usbvmv1.InputKind_INPUT_KIND_KEYBOARD && m.pointerHeld(in.busID)) {
			m.stop(in)
		}
	}
}

func (in *inputDevice) close() {
	if in.replay != nil {
		in.replay.close()
		in.replay = nil
	}
}

// closeInputs removes the input devices of the host when the stream ends.
func (m *Manager) closeInputs() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, in := range m.inputs {
		in.close()
		delete(m.inputs, id)
	}
}

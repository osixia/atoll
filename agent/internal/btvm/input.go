package btvm

import (
	"context"
	"errors"
	"log"
	"slices"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The keyboards and mice of the Bluetooth devices reach the computer as
// those of the USB VM (ARCHITECTURE.md 11.6.4): the same messages
// (internal/vminput), the same input devices of the host, checked event by
// event, and the same rules. A keyboard types nothing until the person
// accepts it, by a click from a device already accepted or by typing on it
// the code the screen shows; accepted once, it is kept with the paired
// devices and types at each connection. A mouse alone is accepted, the mice
// of a device with a keyboard wait with it. Only a paired device is relayed:
// pairing happens only when the person asks for it.

// Bounds of the input the VM sends.
const (
	maxInputs     = 32
	maxInputID    = 1 << 16
	maxInputBatch = 64
	inputRetry    = time.Second
)

// btInput is an input device of the VM and its replay on the host, nil until
// accepted.
type btInput struct {
	address string
	kind    usbvmv1.InputKind
	axes    []*usbvmv1.AbsAxis
	replay  usbvm.Replayer
}

func (in *btInput) close() {
	if in.replay != nil {
		in.replay.Close()
		in.replay = nil
	}
}

// paired tells whether the VM says the device address is paired. The caller
// holds m.mu.
func (m *Manager) paired(address string) bool {
	if m.status == nil {
		return false
	}
	for _, d := range m.status.Devices {
		if d.Address == address && d.Paired {
			return true
		}
	}
	return false
}

// inputState is the state of the input of the device address. The caller
// holds m.mu.
func (m *Manager) inputState(address string) agentv1.InputState {
	has, keyboard := false, false
	for _, in := range m.inputs {
		if in.address == address {
			has = true
			keyboard = keyboard || in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD
		}
	}
	switch {
	case m.forbidden || m.loaded && !m.enabled || m.refused(address, m.status) || !has || !m.paired(address):
		return agentv1.InputState_INPUT_STATE_UNSPECIFIED
	case m.refusedKeyboards[address]:
		return agentv1.InputState_INPUT_STATE_REFUSED
	case !keyboard || slices.Contains(m.acceptedKeyboards, address):
		return agentv1.InputState_INPUT_STATE_ACCEPTED
	}
	return agentv1.InputState_INPUT_STATE_WAITING
}

// KeyboardAvailable counts only a connected keyboard with a live input
// that the agent would actually relay.
func (m *Manager) KeyboardAvailable() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, in := range m.inputs {
		if in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD && m.inputState(in.address) == agentv1.InputState_INPUT_STATE_ACCEPTED &&
			slices.ContainsFunc(m.status.Devices, func(d *btvmv1.Device) bool { return d.Address == in.address && d.Connected }) {
			return true
		}
	}
	return false
}

// Input is what the interface shows of the input of the device address: its
// state, and for a keyboard that waits or was refused, the code to type,
// what was typed of it and the wrong codes.
func (m *Manager) Input(address string) (state agentv1.InputState, code, typed string, failures int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state = m.inputState(address)
	if state != agentv1.InputState_INPUT_STATE_WAITING && state != agentv1.InputState_INPUT_STATE_REFUSED {
		return state, "", "", 0
	}
	k := m.code(address)
	return state, k.Code(), k.Typed(), k.Failures()
}

// code is the code of the keyboard address. The caller holds m.mu.
func (m *Manager) code(address string) *usbvm.KeyboardCode {
	if m.codes == nil {
		m.codes = map[string]*usbvm.KeyboardCode{}
	}
	if m.codes[address] == nil {
		m.codes[address] = &usbvm.KeyboardCode{}
	}
	return m.codes[address]
}

var errNotWaiting = errors.New("Ce clavier n’attend plus votre accord.")

// AnswerKeyboard accepts the keyboard of the device address, which waits or
// was refused, or refuses it, waiting or accepted: refused, it types
// nothing until accepted after all. The answer comes from a device already
// accepted, never from the keyboard itself.
func (m *Manager) AnswerKeyboard(address string, accept bool) error {
	m.mu.Lock()
	state := m.inputState(address)
	keyboard := slices.ContainsFunc(valuesOf(m.inputs), func(in *btInput) bool {
		return in.address == address && in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	})
	switch {
	case !keyboard:
		m.mu.Unlock()
		return errNotWaiting
	case accept && state != agentv1.InputState_INPUT_STATE_WAITING && state != agentv1.InputState_INPUT_STATE_REFUSED:
		m.mu.Unlock()
		return errNotWaiting
	}
	m.setAccepted(address, accept)
	kept, store := m.kept(), m.Store
	m.mu.Unlock()
	log.Printf("btvm: keyboard %s %s", address, map[bool]string{true: "accepted", false: "refused"}[accept])
	return store.save(kept)
}

// setAccepted accepts or refuses the keyboard address; refused, its input
// devices leave the session. The caller holds m.mu.
func (m *Manager) setAccepted(address string, accept bool) {
	m.acceptedKeyboards = slices.DeleteFunc(m.acceptedKeyboards, func(a string) bool { return a == address })
	if m.refusedKeyboards == nil {
		m.refusedKeyboards = map[string]bool{}
	}
	delete(m.codes, address)
	if accept {
		m.acceptedKeyboards = append(m.acceptedKeyboards, address)
		delete(m.refusedKeyboards, address)
		return
	}
	m.refusedKeyboards[address] = true
	m.notReturningLocked(address)
	for _, in := range m.inputs {
		if in.address == address {
			in.close()
		}
	}
}

// forgetKeyboard forgets the answer given about the keyboard address,
// accepted or refused, and its code, once it is forgotten or no longer
// paired; it tells whether there was one. The caller holds m.mu.
func (m *Manager) forgetKeyboard(address string) bool {
	had := slices.Contains(m.acceptedKeyboards, address) || m.refusedKeyboards[address] || m.codes[address] != nil
	m.acceptedKeyboards = slices.DeleteFunc(m.acceptedKeyboards, func(a string) bool { return a == address })
	delete(m.refusedKeyboards, address)
	delete(m.codes, address)
	// Its virtual device goes at once, with the keys it holds pressed.
	for _, in := range m.inputs {
		if in.address == address {
			in.close()
		}
	}
	return had
}

// answeredKeyboards are the keyboards accepted or refused, or with a code.
// The caller holds m.mu.
func (m *Manager) answeredKeyboards() []string {
	answered := slices.Clone(m.acceptedKeyboards)
	for a := range m.refusedKeyboards {
		answered = append(answered, a)
	}
	for a := range m.codes {
		answered = append(answered, a)
	}
	return answered
}

func valuesOf(inputs map[uint32]*btInput) []*btInput {
	list := make([]*btInput, 0, len(inputs))
	for _, in := range inputs {
		list = append(list, in)
	}
	return list
}

// relayInput reads the input of the running VM until ctx ends, opening the
// stream again when it fails.
func (m *Manager) relayInput(ctx context.Context) {
	for ctx.Err() == nil {
		if err := m.readInput(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, errNotRunning) {
			log.Printf("btvm: input: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(inputRetry):
		}
	}
}

func (m *Manager) readInput(ctx context.Context) error {
	vm, err := m.dial(InputPort)
	if err != nil {
		return err
	}
	defer vm.Close()
	stop := context.AfterFunc(ctx, func() { vm.Close() })
	defer stop()
	m.mu.Lock()
	m.inputStream = vm
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.inputStream = nil
		for id, in := range m.inputs {
			in.close()
			delete(m.inputs, id)
		}
		m.mu.Unlock()
	}()
	for {
		var msg usbvmv1.InputMessage
		if err := frame.Read(vm, &msg, usbvm.MaxFrame, nil); err != nil {
			return err
		}
		if err := m.input(&msg); err != nil {
			return err
		}
	}
}

// input handles a message of the VM; an invalid one ends the stream. An
// input device is replayed on the host once accepted only.
func (m *Manager) input(msg *usbvmv1.InputMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch body := msg.Body.(type) {
	case *usbvmv1.InputMessage_Device:
		d := body.Device
		switch {
		case d.Id >= maxInputID || !ValidAddress(d.BusId) || len(m.inputs) >= maxInputs:
			return errors.New("invalid input device")
		case d.Kind == usbvmv1.InputKind_INPUT_KIND_TOUCH:
			if !usbvm.ValidAxes(d.Axes) {
				return errors.New("invalid touch screen")
			}
		case d.Kind != usbvmv1.InputKind_INPUT_KIND_KEYBOARD && d.Kind != usbvmv1.InputKind_INPUT_KIND_MOUSE:
			return errors.New("invalid input device")
		}
		if old := m.inputs[d.Id]; old != nil {
			old.close()
		}
		if m.inputs == nil {
			m.inputs = map[uint32]*btInput{}
		}
		m.inputs[d.Id] = &btInput{address: d.BusId, kind: d.Kind, axes: d.Axes}
		log.Printf("btvm: %s: %s, %s", d.BusId, d.Kind, m.inputState(d.BusId))
		if m.cameBackLocked(d.BusId, d.Kind) && m.Changed != nil {
			m.Changed()
		}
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
		state := m.inputState(in.address)
		if state != agentv1.InputState_INPUT_STATE_ACCEPTED {
			// No longer accepted: its virtual device goes, with the keys it
			// holds pressed.
			in.close()
			// A paired keyboard that waits may type its code; nothing else
			// of it reaches the host.
			if in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD && (state == agentv1.InputState_INPUT_STATE_WAITING || state == agentv1.InputState_INPUT_STATE_REFUSED) {
				accepted := m.code(in.address).Type(e.Events)
				if m.Changed != nil {
					m.Changed()
				}
				if accepted {
					log.Printf("btvm: keyboard %s accepted by its code", in.address)
					mdmjournal.LogDevice(deviceDecision(iconOf(in.address, m.status), mdmjournal.DeviceUsed, mdmjournal.ReasonPerson))
					m.setAccepted(in.address, true)
					kept, store := m.kept(), m.Store
					m.saving.Add(1)
					go func() {
						defer m.saving.Done()
						if err := store.save(kept); err != nil {
							log.Printf("btvm: kept state: %v", err)
						}
					}()
				}
			}
			return nil
		}
		if in.replay == nil {
			newInput := m.newInput
			if newInput == nil {
				newInput = usbvm.NewVirtualInput
			}
			id := e.Id
			r, err := newInput(in.kind, in.axes, func(leds uint32) { m.sendLeds(id, leds) })
			if err != nil {
				log.Printf("btvm: input %d: %v", e.Id, err)
				return nil
			}
			in.replay = r
			if m.Used != nil {
				name := ""
				if m.status != nil {
					for _, d := range m.status.Devices {
						if d.Address == in.address {
							name = d.Name
						}
					}
				}
				used, address, keyboard := m.Used, in.address, in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD
				go used(address, name, keyboard)
			}
		}
		if err := in.replay.Replay(e.Events); err != nil {
			log.Printf("btvm: input %d: %v", e.Id, err)
		}
	default:
		return errors.New("empty input message")
	}
	return nil
}

// sendLeds sends to the VM the lights the session set on the accepted
// keyboard id, never to one that waits.
func (m *Manager) sendLeds(id, leds uint32) {
	m.mu.Lock()
	in, stream := m.inputs[id], m.inputStream
	accepted := in != nil && m.inputState(in.address) == agentv1.InputState_INPUT_STATE_ACCEPTED
	m.mu.Unlock()
	if !accepted || stream == nil {
		return
	}
	m.inputWrite.Lock()
	defer m.inputWrite.Unlock()
	if err := frame.Write(stream, &usbvmv1.InputLeds{Id: id, Leds: leds & 0b111}, usbvm.MaxFrame); err != nil {
		log.Printf("btvm: lights of %d: %v", id, err)
	}
}

package btvm

import (
	"bytes"
	"errors"
	"log"
	"slices"
	"sync/atomic"

	"github.com/osixia/atoll/contracts/strict"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"google.golang.org/protobuf/proto"
)

// What osixia-atoll-agent keeps for the Bluetooth has two parts (ARCHITECTURE.md
// 2.1): at the computer, as technical state, the keyboards and mice paired
// and accepted, needed to type the secret before any space opens; the
// settings of the person in their space: the Bluetooth on or off, and the
// other devices paired, headsets and speakers, given to the VM once it
// opens. Before, the Bluetooth is on, where the policy allows it, for the
// keyboards.

// personalFile is the part of the person, in their space.
const personalFile = "bluetooth.pb"

// The services of an input device, as BlueZ writes them in the information
// of a paired device: HID, and HID over GATT.
var inputServices = [][]byte{[]byte("00001124-0000-1000-8000-00805f9b34fb"), []byte("00001812-0000-1000-8000-00805f9b34fb")}

// inputPaired tells a keyboard or a mouse from what the VM keeps of it. The
// VM, and the device, may say false: a device that claims to be one only
// keeps its key at the computer.
func inputPaired(info []byte) bool {
	lower := bytes.ToLower(info)
	return slices.ContainsFunc(inputServices, func(s []byte) bool { return bytes.Contains(lower, s) })
}

// personalRef is the space of the person open, shared by the copies of the
// store, read without lock.
type personalRef struct{ files atomic.Pointer[personaldir.Files] }

// Personal is the space of the person open, nil before.
func (s Store) Personal() personaldir.Files {
	if s.personal == nil {
		return nil
	}
	if f := s.personal.files.Load(); f != nil {
		return *f
	}
	return nil
}

// splitKept gives the part of the computer and that of the person of k.
func splitKept(k *btvmv1.Kept) (computer, person *btvmv1.Kept) {
	computer = &btvmv1.Kept{AcceptedKeyboards: slices.Clone(k.AcceptedKeyboards)}
	person = &btvmv1.Kept{Off: k.Off}
	inputs := map[string]bool{}
	if k.Keys != nil {
		computer.Keys = &btvmv1.Keys{Address: k.Keys.Address}
		person.Keys = &btvmv1.Keys{Address: k.Keys.Address}
		for _, s := range k.Keys.Stored {
			if inputPaired(s.Info) {
				inputs[s.Address] = true
				computer.Keys.Stored = append(computer.Keys.Stored, proto.Clone(s).(*btvmv1.Stored))
			} else {
				person.Keys.Stored = append(person.Keys.Stored, proto.Clone(s).(*btvmv1.Stored))
			}
		}
	}
	for _, a := range k.Connected {
		if inputs[a] {
			computer.Connected = append(computer.Connected, a)
		} else {
			person.Connected = append(person.Connected, a)
		}
	}
	return computer, person
}

// mergeKept puts the devices of the person beside those of the computer, on
// the same adapter only; of the person, never a keyboard or a mouse.
func mergeKept(computer, person *btvmv1.Kept) *btvmv1.Kept {
	k := proto.Clone(computer).(*btvmv1.Kept)
	k.Off = false
	if person == nil {
		return k
	}
	k.Off = person.Off
	if person.Keys == nil {
		return k
	}
	if k.Keys == nil {
		k.Keys = &btvmv1.Keys{Address: person.Keys.Address}
	}
	if person.Keys.Address != k.Keys.Address {
		return k
	}
	added := map[string]bool{}
	for _, s := range person.Keys.Stored {
		if inputPaired(s.Info) || slices.ContainsFunc(k.Keys.Stored, func(c *btvmv1.Stored) bool { return c.Address == s.Address }) {
			continue
		}
		k.Keys.Stored = append(k.Keys.Stored, proto.Clone(s).(*btvmv1.Stored))
		added[s.Address] = true
	}
	for _, a := range person.Connected {
		if added[a] {
			k.Connected = append(k.Connected, a)
		}
	}
	return k
}

// readPersonal reads the part of the person, checked as what the VM sends;
// nil when none or not valid.
func readPersonal(files personaldir.Files) *btvmv1.Kept {
	b, err := files.Read(personalFile, MaxFrame)
	if err != nil {
		return nil
	}
	var k btvmv1.Kept
	if err := strict.Unmarshal(b, &k); err != nil {
		log.Printf("btvm: devices of the person not read: %v", err)
		return nil
	}
	if k.Keys != nil && checkKeys(k.Keys) != nil || len(k.Connected) > maxStored || slices.ContainsFunc(k.Connected, func(a string) bool { return !ValidAddress(a) }) {
		log.Print("btvm: devices of the person not valid")
		return nil
	}
	return &k
}

// Reload takes the devices of the person from the space now open, or none
// (Closed), beside the keyboards and mice of the computer, and gives them
// to the VM at once when it runs.
func (m *Manager) Reload(files personaldir.Files) {
	if _, closed := files.(personaldir.Closed); closed {
		files = nil
	}
	var person *btvmv1.Kept
	if files != nil {
		person = readPersonal(files)
	}
	m.mu.Lock()
	m.load()
	computer, _ := splitKept(m.kept())
	if m.Store.personal == nil {
		m.Store.personal = &personalRef{}
	}
	if files == nil {
		m.Store.personal.files.Store(nil)
	} else {
		m.Store.personal.files.Store(&files)
	}
	merged := mergeKept(computer, person)
	m.keys, m.connected, m.enabled = merged.Keys, merged.Connected, !merged.Off
	m.syncAdapterLocked()
	m.revokeLocked()
	m.mu.Unlock()
	// On or off as the person left it: the VM stops or starts.
	select {
	case m.wake <- struct{}{}:
	default:
	}
	if err := m.sendSetup(); err != nil && !errors.Is(err, errNotRunning) {
		log.Printf("btvm: devices of the person: %v", err)
	}
	if m.Changed != nil {
		m.Changed()
	}
}

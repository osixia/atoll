package btvm

import (
	"bytes"
	"log"
	"slices"

	"google.golang.org/protobuf/proto"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/strict"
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

// hasPersonal tells whether k has devices of a person, neither keyboard nor
// mouse.
func hasPersonal(k *btvmv1.Keys) bool { return len(personalOf(k)) > 0 }

func personalOf(k *btvmv1.Keys) []*btvmv1.Stored {
	_, person := splitKept(&btvmv1.Kept{Keys: k})
	return person.GetKeys().GetStored()
}

// Reload takes the devices of the person from the space now open, or none
// (Closed), beside the keyboards and mice of the computer. A running VM
// reads its keys only when it starts, and is not trusted to forget those of
// another person: it starts again from its image when it lacks devices of
// this person or may know some of the previous one (ARCHITECTURE.md
// 11.6.4). It keeps running otherwise, a keyboard in use staying connected.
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
	merged := mergeKept(computer, person)
	same := slices.EqualFunc(personalOf(m.keys), personalOf(merged.Keys), func(a, b *btvmv1.Stored) bool { return proto.Equal(a, b) })
	if m.conn != nil && (!same || m.personal && m.Store.personal != files) {
		m.renewLocked()
	}
	m.Store.personal = files
	m.keys, m.connected, m.enabled = merged.Keys, merged.Connected, !merged.Off
	m.syncAdapterLocked()
	m.revokeLocked()
	m.mu.Unlock()
	// On or off as the person left it: the VM stops or starts.
	select {
	case m.wake <- struct{}{}:
	default:
	}
	if m.Changed != nil {
		m.Changed()
	}
}

// renewLocked has the running VM start again from its image. From now on
// nothing it says counts, and the adapter, the input, the sound and the
// state leave it at once, without waiting for its stop. The caller holds
// m.mu.
func (m *Manager) renewLocked() {
	m.cutLocked()
	m.renew, m.status = true, nil
	for _, in := range m.inputs {
		in.close()
	}
	m.closeAudio()
	m.syncAdapterLocked()
}

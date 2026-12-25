package usbvm

import "errors"

// Passing is what osixia-atoll-agent lets through from the USB VM, which
// runs from the start of the computer to its end: the VM is not trusted to
// hold anything back (ARCHITECTURE.md 2.1, « Avant l’ouverture d’un
// coffre »). The zero value lets nothing through.
type Passing struct {
	// Open: a space is open, everything passes by its own rules. The rest
	// is what passes before.
	Open bool
	// Typing: what serves to type the secret, the keyboards and mice, by
	// their admission (input.go), and the FIDO function of the security
	// keys.
	Typing bool
	// Files: those of the storage devices, on a new computer.
	Files bool
	// Adapter: the Bluetooth adapter.
	Adapter bool
}

var errClosed = errors.New("Ouvrez d’abord votre espace avec votre code de déverrouillage.")

// passes is Passes, nothing when unset. The caller holds m.mu.
func (m *Manager) passes() Passing {
	if m.Passes == nil {
		return Passing{}
	}
	p := m.Passes()
	if p.Open {
		return Passing{Open: true, Typing: true, Files: true, Adapter: true}
	}
	return p
}

// filesPass tells whether the files of the storage devices pass.
func (m *Manager) filesPass() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.passes().Files
}

// syncPassing gives to the computer, its network VM and its session what
// passes now among the devices present, and takes the rest back. The
// caller holds m.mu.
func (m *Manager) syncPassing() {
	p := m.passes()
	m.syncLends(m.connected && p.Open, m.devices)
	if m.connected {
		m.refreshNetwork()
		m.syncBluetooth()
	}
	m.syncAudio()
}

// Recheck applies at once a change of what passes: a space open or closed,
// the computer locked or unlocked, its configuration, the lid. What no longer passes stops,
// what passes begins.
func (m *Manager) Recheck() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connected {
		m.firstKeyboards()
	}
	m.stopRefused()
	if !m.kept {
		m.syncPassing()
	}
	// The files of the keys may be told, or no longer.
	if m.devicesChanged != nil {
		close(m.devicesChanged)
		m.devicesChanged = nil
	}
	if m.Changed != nil {
		m.Changed()
	}
}

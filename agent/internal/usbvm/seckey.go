package usbvm

import (
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/uhid"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// The security key that opens a vault (ARCHITECTURE.md 6.0.1): the VM
// relays the reports of its FIDO function alone (cmd/osixia-atoll-usbvm-agent/seckey.go),
// and osixia-atoll-agent declares to the computer a FIDO function of its own
// (uhid), whose hidraw node the tools of the vault use. The kernel of the
// computer never reads what the key declares: its keyboard, which types
// codes, cannot reach it.

var (
	ErrNoSecurityKey      = errors.New("Branchez votre clé de sécurité.")
	ErrSeveralSecurityKey = errors.New("Plusieurs clés de sécurité sont branchées : laissez-en une seule.")
	errKeyFailed          = errors.New("Votre clé de sécurité ne répond pas : retirez-la puis rebranchez-la.")
)

// keyAnswer bounds the wait for the VM to open the FIDO function.
const keyAnswer = 5 * time.Second

// SecurityKey is the security key held for a vault: Path is its hidraw
// node on the computer, until Close.
type SecurityKey struct {
	Path  string
	close func()
}

// Close lets the key go: the VM gets it back, and the environment that
// had it, if any, gets it again.
func (k *SecurityKey) Close() { k.close() }

// createUHID declares the FIDO function on the computer; for the tests.
var createUHID = uhid.Create

// keyDial opens the stream to the VM; for the tests.
var keyDial = dialVM

// noteKeys notes the security keys the VM drives, and forgets those
// unplugged. The caller holds m.mu.
func (m *Manager) noteKeys() {
	present := map[string]bool{}
	for _, d := range m.devices {
		present[d.BusId] = true
		if d.SecurityKey {
			if m.seenKeys == nil {
				m.seenKeys = map[string]bool{}
			}
			m.seenKeys[d.BusId] = true
		}
	}
	for busID := range m.seenKeys {
		if !present[busID] {
			delete(m.seenKeys, busID)
		}
	}
}

// HeldSecurityKeys names, as the interface does (usbvm-<agentipc.USBRef>), the security
// keys an environment holds: they serve no vault until taken back
// (ARCHITECTURE.md 11.6.1, « Une clé qu’un îlot tient »).
func (m *Manager) HeldSecurityKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune()
	var ids []string
	for busID := range m.seenKeys {
		if m.relays[busID] != nil {
			ids = append(ids, "usbvm-"+m.ref(busID))
		}
	}
	slices.Sort(ids)
	return ids
}

// SecurityKeys names the security keys plugged in that a vault may use,
// in no environment, each name new once the devices change, and gives a
// channel closed then.
func (m *Manager) SecurityKeys() ([]string, <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune()
	var ids []string
	passes := m.passes().Typing
	for _, d := range m.devices {
		if passes && m.connected && d.SecurityKey && !m.lent(d.BusId) && m.relays[d.BusId] == nil {
			ids = append(ids, fmt.Sprintf("usbvm:%s:%d", d.BusId, m.devicesGen))
		}
	}
	if m.devicesChanged == nil {
		m.devicesChanged = make(chan struct{})
	}
	return ids, m.devicesChanged
}

// OpenSecurityKey holds the single security key plugged in, in no
// environment, for one operation of a vault: one an islet holds is taken
// back by the person first (ARCHITECTURE.md 11.6.1, « Une clé qu’un îlot
// tient »).
func (m *Manager) OpenSecurityKey() (*SecurityKey, error) {
	m.mu.Lock()
	m.prune()
	var busID string
	n := 0
	for _, d := range m.devices {
		if d.SecurityKey && !m.lent(d.BusId) && m.relays[d.BusId] == nil {
			busID = d.BusId
			n++
		}
	}
	switch {
	case !m.connected || n == 0 || !m.passes().Typing:
		m.mu.Unlock()
		return nil, ErrNoSecurityKey
	case n > 1:
		m.mu.Unlock()
		return nil, ErrSeveralSecurityKey
	case m.keyHeld != "":
		m.mu.Unlock()
		return nil, errors.New("Votre clé de sécurité sert déjà : réessayez dans un instant.")
	}
	m.keyHeld = busID
	cid, number := m.cid, m.listed(busID).Number
	m.mu.Unlock()

	var once sync.Once
	release := func(stream *os.File, dev *uhid.Device) {
		once.Do(func() {
			if dev != nil {
				dev.Close()
			}
			if stream != nil {
				stream.Close()
			}
			m.mu.Lock()
			m.keyHeld = ""
			m.mu.Unlock()
			log.Printf("usbvm: security key %s let go", busID)
		})
	}
	// The VM may still let the key go from the environment.
	var stream *os.File
	var err error
	for deadline := time.Now().Add(keyAnswer); ; time.Sleep(200 * time.Millisecond) {
		stream, err = openKeyStream(cid, busID, number)
		if err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		log.Printf("usbvm: security key %s: %v", busID, err)
		release(nil, nil)
		return nil, errKeyFailed
	}
	dev, err := createUHID("osixia-atoll-key-" + busID)
	if err != nil {
		log.Printf("usbvm: security key %s: %v", busID, err)
		release(stream, nil)
		return nil, errKeyFailed
	}
	go func() {
		defer release(stream, dev)
		for report := range dev.Reports() {
			if !ValidOutputReport(report) || frame.Write(stream, &usbvmv1.HidReport{Data: report}, MaxFrame) != nil {
				return
			}
		}
	}()
	go func() {
		defer release(stream, dev)
		for {
			var r usbvmv1.HidReport
			if frame.Read(stream, &r, MaxFrame, nil) != nil || !ValidInputReport(r.Data) || dev.Send(r.Data) != nil {
				return
			}
		}
	}()
	log.Printf("usbvm: security key %s held, %s on the computer", busID, dev.Path)
	return &SecurityKey{Path: dev.Path, close: func() { release(stream, dev) }}, nil
}

// openKeyStream asks the VM for the FIDO function of busID.
func openKeyStream(cid uint32, busID string, number uint32) (*os.File, error) {
	stream, err := keyDial(cid, &usbvmv1.HostRequest{Number: number, Body: &usbvmv1.HostRequest_SecurityKey{SecurityKey: &usbvmv1.SecurityKey{BusId: busID}}})
	if err != nil {
		return nil, err
	}
	_ = stream.SetReadDeadline(time.Now().Add(keyAnswer))
	var opened usbvmv1.SecurityKeyOpened
	if err := frame.Read(stream, &opened, MaxFrame, nil); err != nil {
		stream.Close()
		return nil, err
	}
	if opened.Error != "" {
		stream.Close()
		return nil, fmt.Errorf("the VM: %.200q", opened.Error)
	}
	_ = stream.SetReadDeadline(time.Time{})
	return stream, nil
}

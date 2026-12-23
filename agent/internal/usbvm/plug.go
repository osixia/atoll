package usbvm

import (
	"crypto/rand"
	"encoding/hex"
	"os"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

// plugging is a device plugged in: what a person chose and what an islet
// has is that device, never its socket (ARCHITECTURE.md 11.1). Another one
// there, or the same plugged in again, is a new one, with its own mark.
type plugging struct {
	mark     string
	identity string
	// number is Device.number in the VM that runs.
	number uint32
	// present is false while the VM that had it is stopped, until the next
	// one lists it: the same device there is then taken for the same plugging.
	present bool
}

// ref is the reference of the device busID of the inventory
// (agentipc.USBRef). The caller holds m.mu.
func (m *Manager) ref(busID string) string {
	mark := ""
	if d := m.listed(busID); d != nil {
		p := m.plugs[busID]
		if p == nil {
			p = m.plug(d)
		}
		mark = p.mark
	}
	return agentipc.USBRef(busID, mark)
}

// listed is the device busID of the inventory. The caller holds m.mu.
func (m *Manager) listed(busID string) *usbvmv1.Device {
	for _, d := range m.devices {
		if d.BusId == busID {
			return d
		}
	}
	return nil
}

// plug notes a device plugged in. The caller holds m.mu.
func (m *Manager) plug(d *usbvmv1.Device) *plugging {
	mark := make([]byte, 8)
	_, _ = rand.Read(mark)
	p := &plugging{mark: hex.EncodeToString(mark), identity: identity(d), number: d.Number, present: true}
	if m.plugs == nil {
		m.plugs = map[string]*plugging{}
	}
	m.plugs[d.BusId] = p
	return p
}

// same gives the bus identifier of the device ref, if it is the one plugged
// in there now. The caller holds m.mu.
func (m *Manager) same(ref string) (string, error) {
	busID, mark := agentipc.CutUSBRef(ref)
	switch p := m.plugs[busID]; {
	case m.listed(busID) == nil || p == nil || !p.present:
		return busID, ErrGone
	case mark == "" || p.mark != mark:
		return busID, ErrOther
	}
	return busID, nil
}

// was tells whether ref names the device busID, plugged in or in the VM that
// stopped; a bare bus identifier names whichever is there. The caller holds
// m.mu.
func (m *Manager) was(ref string) (busID string, ok bool) {
	busID, mark := agentipc.CutUSBRef(ref)
	if busID == ref {
		return busID, true
	}
	p := m.plugs[busID]
	return busID, p != nil && mark != "" && p.mark == mark
}

// Mark is the mark of the device plugged in busID now, empty without one.
func (m *Manager) Mark(busID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.plugs[busID]; p != nil && p.present {
		return p.mark
	}
	return ""
}

// Away tells whether the device busID of this mark was in the VM when it
// stopped, and may come back with the next one.
func (m *Manager) Away(busID, mark string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.plugs[busID]
	return p != nil && !p.present && p.mark == mark
}

// number has request name, to the VM, the device the inventory has. The
// caller holds m.mu.
func (m *Manager) number(request *usbvmv1.HostRequest) {
	busID := ""
	switch body := request.Body.(type) {
	case *usbvmv1.HostRequest_Redirect:
		busID = body.Redirect.BusId
	case *usbvmv1.HostRequest_ReadFile:
		busID = body.ReadFile.BusId
	case *usbvmv1.HostRequest_WriteFile:
		busID = body.WriteFile.BusId
	case *usbvmv1.HostRequest_Play:
		busID = body.Play.BusId
	case *usbvmv1.HostRequest_Record:
		busID = body.Record.BusId
	case *usbvmv1.HostRequest_Bluetooth:
		busID = body.Bluetooth.BusId
	}
	request.Number = 0
	if d := m.listed(busID); d != nil {
		request.Number = d.Number
	}
}

// dial opens a stream to the VM for request, about a device of the
// inventory. The caller does not hold m.mu.
func (m *Manager) dial(busID string, request *usbvmv1.HostRequest) (*os.File, error) {
	m.mu.Lock()
	cid := m.cid
	gone := m.listed(busID) == nil
	m.number(request)
	m.mu.Unlock()
	if gone {
		return nil, ErrGone
	}
	return dialVM(cid, request)
}

// remaining are the devices of the next inventory that were already there:
// without those plugged in, or again, since the last one, on a socket that
// had one. The caller holds m.mu.
func (m *Manager) remaining(devices []*usbvmv1.Device) []*usbvmv1.Device {
	var kept []*usbvmv1.Device
	for _, d := range devices {
		if p := m.plugs[d.BusId]; p != nil && !p.is(d) {
			continue
		}
		kept = append(kept, d)
	}
	return kept
}

// is tells whether d is the device p. After a restart of the VM, which
// numbers its devices anew, only what they declare tells.
func (p *plugging) is(d *usbvmv1.Device) bool {
	return identity(d) == p.identity && (!p.present || d.Number == p.number)
}

// followPlugs notes the devices plugged in and unplugged: all that a device
// unplugged had ends with it, its stream to an islet first. The caller
// holds m.mu.
func (m *Manager) followPlugs(connected bool, devices []*usbvmv1.Device) {
	if !connected {
		for _, p := range m.plugs {
			p.present = false
			m.returning = true
		}
		return
	}
	here := map[string]*usbvmv1.Device{}
	for _, d := range devices {
		here[d.BusId] = d
	}
	for busID, p := range m.plugs {
		d := here[busID]
		switch {
		case d != nil && p.is(d):
			p.present, p.number = true, d.Number
		case d != nil || p.present:
			m.unplugged(busID, p)
		}
	}
	for busID, d := range here {
		if m.plugs[busID] == nil {
			m.plug(d)
		}
	}
}

// settlePlugs ends, once the inventory of a VM started again settled, the
// devices of the former one that did not come back. The caller holds m.mu.
func (m *Manager) settlePlugs() {
	if !m.returning || !m.settled {
		return
	}
	m.returning = false
	for busID, p := range m.plugs {
		if !p.present {
			m.unplugged(busID, p)
		}
	}
	if m.Back != nil {
		go m.Back()
	}
}

func (m *Manager) unplugged(busID string, p *plugging) {
	delete(m.plugs, busID)
	m.detach(busID)
	if m.Gone != nil {
		m.Gone(busID, p.mark)
	}
}

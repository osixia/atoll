package usbvm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Lending a device of the VM to the computer itself (ARCHITECTURE.md 11.6.1,
// « Prêt d’un périphérique à l’ordinateur »): the VM keeps the controller, its
// kernel exports the device over USB/IP (Lend, cmd/osixia-atoll-usbvm-agent/lend.go), and
// vhci_hcd of the computer drives it (vhci.go). osixia-atoll-agent decides, by the
// policy (policy.Lend), for the devices that need it only.

// LendState is where the lending of a device stands.
type LendState string

const (
	// LendWaiting: the policy asks the person, who has not answered.
	LendWaiting LendState = "waiting"
	// LendPreparing: lent, the computer not driving it yet.
	LendPreparing LendState = "preparing"
	LendLent      LendState = "lent"
	// LendIgnored: the person chose not to, or to lend it no more, until it
	// is plugged in again.
	LendIgnored LendState = "ignored"
	// LendRefused: the policy or the computer does not allow it (Reason).
	LendRefused LendState = "refused"
	// LendFailed: the lending did not succeed (Reason); the person may try
	// again.
	LendFailed LendState = "failed"
)

// Lending is the lending of a device, for the local API.
type Lending struct {
	State  LendState
	Reason string
}

// lending is the lending of a device: its port of vhci_hcd once attached,
// and its network cards relayed to the network VM, by name.
type lending struct {
	Lending
	// identity and name are those the device declares, for LendMemory.
	identity, name string
	port           int
	cards []string
	net   LentNetwork
}

// lendAnswer bounds the wait for the answer of the VM to Lend.
const lendAnswer = 10 * time.Second

// agentState is the state of the lending for the local API.
func (l *lending) agentState() agentv1.LendState {
	switch l.State {
	case LendWaiting:
		return agentv1.LendState_LEND_STATE_WAITING
	case LendPreparing:
		return agentv1.LendState_LEND_STATE_PREPARING
	case LendLent:
		return agentv1.LendState_LEND_STATE_LENT
	case LendIgnored:
		return agentv1.LendState_LEND_STATE_IGNORED
	case LendRefused:
		return agentv1.LendState_LEND_STATE_REFUSED
	case LendFailed:
		return agentv1.LendState_LEND_STATE_FAILED
	}
	return agentv1.LendState_LEND_STATE_UNSPECIFIED
}

// needsLending are the vendors of the devices only the computer can drive:
// DisplayLink (17e9), whose screens a closed program draws (ARCHITECTURE.md
// 10.2).
var needsLending = []uint32{0x17e9}

// NeedsLending tells whether d is a device that works only lent to the
// computer. The device declares its vendor and can lie: a device that says
// it is one is lent only by the decision of osixia-atoll-agent, its keyboard,
// storage or network functions never served as such (lendServed).
func NeedsLending(d *usbvmv1.Device) bool { return slices.Contains(needsLending, d.VendorId) }

// lendServed are the interface classes the computer serves on a device
// lent: the vendor's own (the image of DisplayLink, DisplayLinkManager),
// sound (a speaker and a microphone of PipeWire), and the network (02, 0a)
// when network says so: its card then goes to the network VM, without an
// address on the computer (ARCHITECTURE.md 11.6.1). Every other one stays
// unauthorized.
func lendServed(network bool) func(class uint8) bool {
	return func(class uint8) bool {
		return class == 0xff || class == 0x01 || network && (class == 0x02 || class == 0x0a)
	}
}

// LentNetwork relays the network card of a device lent to the network VM
// (netvm.Manager): prepared before the card appears, added once it is,
// removed when the lending ends.
type LentNetwork interface {
	PrepareLent(ctx context.Context) error
	AddLent(ctx context.Context, card, mac string) error
	RemoveLent(ctx context.Context, card string)
}

// lentCardWait bounds the wait for the network card of a device lent once
// its functions are authorized.
var lentCardWait = 5 * time.Second

// lendMode is the policy of the lendings; LendAsk without one.
func (m *Manager) lendMode() policy.Lend {
	if m.LendMode == nil {
		return policy.LendAsk
	}
	return m.LendMode()
}

// lendRefusal tells why no device may be lent now, empty when one may.
func (m *Manager) lendRefusal() string {
	if m.lendMode() == policy.LendNever {
		return "désactivé par les réglages de cet ordinateur"
	}
	if m.CanLend != nil {
		if why := m.CanLend(); why != "" {
			return why
		}
	}
	return ""
}

// Lent tells whether the device busID is lent, or being lent, to the
// computer: it then serves no environment, no network VM, no sound card of
// the VM. The caller holds m.mu.
func (m *Manager) lent(busID string) bool {
	l := m.lendings[busID]
	return l != nil && (l.State == LendPreparing || l.State == LendLent)
}

// syncLends follows the devices that need lending: a new one is lent, asked
// about or refused by the policy; one that left, or a VM that stopped, ends
// its lending. The caller holds m.mu.
func (m *Manager) syncLends(connected bool, devices []*usbvmv1.Device) {
	for busID, l := range m.lendings {
		if !connected || !slices.ContainsFunc(devices, func(d *usbvmv1.Device) bool { return d.BusId == busID && NeedsLending(d) }) {
			m.endLending(busID, l)
			delete(m.lendings, busID)
		}
	}
	if !connected {
		return
	}
	for _, d := range devices {
		if !NeedsLending(d) || m.lendings[d.BusId] != nil {
			continue
		}
		if m.lendings == nil {
			m.lendings = map[string]*lending{}
		}
		l := &lending{port: -1, identity: lendIdentity(d), name: lendName(d.Manufacturer + " " + d.Product)}
		m.lendings[d.BusId] = l
		m.decideLending(d.BusId, l)
	}
}

// decideLending applies the policy to a device not lent: refused, asked
// about, or lent at once, by the policy « always » or because the person
// chose not to be asked again for it (LendMemory), which never overrides a
// refusal. The caller holds m.mu.
func (m *Manager) decideLending(busID string, l *lending) {
	if why := m.lendRefusal(); why != "" {
		l.Lending = Lending{State: LendRefused, Reason: why}
		return
	}
	if m.lendMode() == policy.LendAlways || m.LendMemory.Has(l.identity) {
		m.startLending(busID, l)
		return
	}
	l.Lending = Lending{State: LendWaiting}
}

// LendPolicyChanged applies a new policy to the lendings: a lending it no
// longer allows ends at once, a device waiting is lent once the policy says
// always, one refused is asked about again once it allows it.
func (m *Manager) LendPolicyChanged() {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for busID, l := range m.lendings {
		before := l.Lending
		switch {
		case m.lendRefusal() != "":
			if l.State != LendRefused {
				m.endLending(busID, l)
				l.Lending = Lending{State: LendRefused, Reason: m.lendRefusal()}
			}
		case l.State == LendRefused || l.State == LendWaiting && (m.lendMode() == policy.LendAlways || m.LendMemory.Has(l.identity)):
			m.decideLending(busID, l)
		}
		changed = changed || before != l.Lending
	}
	if changed && m.Changed != nil {
		m.Changed()
	}
}

// Lend lends the device busID to the computer, at the request of the
// person: a device that needs it, waiting, ignored or failed, as the policy
// allows; remember keeps it too, lent without question from then on.
func (m *Manager) Lend(busID string, remember bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.lendings[busID]
	if l == nil {
		return errors.New("Ce périphérique n’est plus branché.")
	}
	if why := m.lendRefusal(); why != "" {
		return fmt.Errorf("Ce périphérique ne peut pas être utilisé : %s.", why)
	}
	switch l.State {
	case LendPreparing, LendLent:
		return nil
	case LendRefused:
		return fmt.Errorf("Ce périphérique ne peut pas être utilisé : %s.", l.Reason)
	}
	if remember {
		if m.LendMemory == nil {
			return errors.New("Cette station d’accueil ne peut pas être retenue.")
		}
		if err := m.LendMemory.Remember(l.identity, l.name); err != nil {
			return err
		}
	}
	m.startLending(busID, l)
	if m.Changed != nil {
		m.Changed()
	}
	return nil
}

// Unlend gives back to the VM a device lent, or leaves a device waiting
// unused, until it is plugged in again.
func (m *Manager) Unlend(busID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.lendings[busID]
	if l == nil {
		return errors.New("Ce périphérique n’est plus branché.")
	}
	m.endLending(busID, l)
	if l.State != LendRefused {
		l.Lending = Lending{State: LendIgnored}
	}
	if m.Changed != nil {
		m.Changed()
	}
	return nil
}

// ForgetLend asks again for the dock identity kept: at its next plugging in,
// a lending under way going on.
func (m *Manager) ForgetLend(identity string) error {
	if err := m.LendMemory.Forget(identity); err != nil {
		return err
	}
	if m.Changed != nil {
		m.Changed()
	}
	return nil
}

// Lendings are the lendings of the devices that need one, by bus
// identifier, for the local API.
func (m *Manager) Lendings() map[string]Lending {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Lending{}
	for busID, l := range m.lendings {
		out[busID] = l.Lending
	}
	return out
}

// startLending lends the device in the background, the computer driving it
// once it says so. The caller holds m.mu.
func (m *Manager) startLending(busID string, l *lending) {
	l.Lending, l.port = Lending{State: LendPreparing}, -1
	// Its network adapter leaves the network VM, its sound cards the
	// session: the computer serves them now (syncNetwork, syncAudio).
	if link := m.networkLinks[busID]; link != nil {
		link.cancel()
		delete(m.networkLinks, busID)
	}
	cid := m.cid
	var network LentNetwork
	if m.LentNetwork != nil {
		network = m.LentNetwork()
	}
	go func() {
		port, cards, err := lendDevice(cid, busID, network)
		m.mu.Lock()
		defer m.mu.Unlock()
		// Ended or replaced meanwhile: let the device go.
		if m.lendings[busID] != l || l.State != LendPreparing {
			for _, card := range cards {
				go network.RemoveLent(context.Background(), card)
			}
			if port >= 0 {
				_ = vhciDetach(port)
			}
			return
		}
		l.cards, l.net = cards, network
		if err != nil {
			log.Printf("usbvm: %s not lent to the computer: %v", busID, err)
			l.Lending = Lending{State: LendFailed, Reason: "La préparation n’a pas abouti."}
		} else {
			log.Printf("usbvm: %s lent to the computer on port %d of vhci_hcd", busID, port)
			l.Lending, l.port = Lending{State: LendLent}, port
		}
		if m.Changed != nil {
			m.Changed()
		}
	}()
}

// endLending lets a device lent go, at once: the kernel of the computer
// closes the stream, and the VM gives the device back to its drivers. The
// caller holds m.mu.
func (m *Manager) endLending(busID string, l *lending) {
	// Its network cards leave the network VM, in the background: the card
	// itself leaves with the device.
	for _, card := range l.cards {
		go l.net.RemoveLent(context.Background(), card)
	}
	l.cards = nil
	if l.port >= 0 && l.State == LendLent {
		if err := vhciDetach(l.port); err != nil {
			log.Printf("usbvm: %s: end of the lending: %v", busID, err)
		} else {
			log.Printf("usbvm: %s given back to the VM", busID)
		}
	}
	// A lending still preparing finds itself ended (startLending).
	l.port = -1
	if l.State == LendPreparing || l.State == LendLent {
		l.State = LendIgnored
	}
}

// endLendings ends every lending, when the VM stops or osixia-atoll-agent ends.
func (m *Manager) endLendings() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for busID, l := range m.lendings {
		m.endLending(busID, l)
		delete(m.lendings, busID)
	}
}

// lendDevice lends a device, lendTo by default; for the tests.
var lendDevice = lendTo

// lendTo asks the VM for the device busID and gives the stream to
// vhci_hcd, then authorizes on the computer the device and the interfaces
// it serves, its network ones only when network takes its cards. It
// returns the port of vhci_hcd, -1 when none was taken, and the network
// cards relayed.
func lendTo(cid uint32, busID string, network LentNetwork) (int, []string, error) {
	if err := vhciPrepare(); err != nil {
		return -1, nil, err
	}
	// The network cards kept from NetworkManager before they appear;
	// otherwise, never authorized.
	ctx := context.Background()
	if network != nil {
		if err := network.PrepareLent(ctx); err != nil {
			log.Printf("usbvm: %s: no network: %v", busID, err)
			network = nil
		}
	}
	stream, err := dialVM(cid, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Lend{Lend: &usbvmv1.Lend{BusId: busID}}})
	if err != nil {
		return -1, nil, err
	}
	// The kernel holds its own reference once attached.
	defer stream.Close()
	// A VM that does not answer leaves the device unlent, not preparing.
	_ = stream.SetReadDeadline(time.Now().Add(lendAnswer))
	answer, err := readLent(stream)
	if err != nil {
		return -1, nil, err
	}
	port, err := vhciFreePort(answer.Speed)
	if err != nil {
		return -1, nil, err
	}
	if err := vhciAttach(port, stream.Fd(), answer.BusNum<<16|answer.DevNum, answer.Speed); err != nil {
		return -1, nil, fmt.Errorf("vhci-hcd attach: %w", err)
	}
	device, err := vhciDevice(port)
	var served []uint8
	if err == nil {
		if served, err = vhciAuthorize(device, lendServed(network != nil)); err == nil {
			log.Printf("usbvm: %s is %s on the computer, classes %x served", busID, device, served)
		}
	}
	if err != nil {
		_ = vhciDetach(port)
		return -1, nil, err
	}
	var cards []string
	if network != nil && (slices.Contains(served, 0x02) || slices.Contains(served, 0x0a)) {
		for _, c := range vhciCards(device, lentCardWait) {
			if err := network.AddLent(ctx, c.name, c.mac); err != nil {
				log.Printf("usbvm: %s: network card %s: %v", busID, c.name, err)
				continue
			}
			cards = append(cards, c.name)
		}
	}
	return port, cards, nil
}

// readLent reads the answer of the VM, untrusted: its bounds are checked
// before vhci_hcd takes them.
func readLent(stream *os.File) (*usbvmv1.Lent, error) {
	var answer usbvmv1.Lent
	if err := frame.Read(stream, &answer, MaxFrame, nil); err != nil {
		return nil, fmt.Errorf("answer of the VM: %w", err)
	}
	if answer.Error != "" {
		return nil, fmt.Errorf("the VM does not lend it: %.200s", answer.Error)
	}
	if answer.BusNum == 0 || answer.BusNum > 0xffff || answer.DevNum == 0 || answer.DevNum > 127 || answer.Speed == 0 || answer.Speed > 6 {
		return nil, errors.New("answer of the VM out of bounds")
	}
	return &answer, nil
}

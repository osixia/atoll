package usbvm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/usbdev"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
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
	identity, name  string
	vendor, product uint32
	serial          string
	port            int
	cancel          context.CancelFunc
	cards           []string
	net             LentNetwork
	// why is the reason of the lending under way, for the audit journal
	// once lent (auditLend).
	why string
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

// lendServed tells which interfaces the computer serves on a device lent,
// and which of them it offers to its drivers: the vendor's own (ff, the
// image of DisplayLink), for DisplayLinkManager alone, never offered to a
// driver of the kernel; sound (01, snd-usb-audio: a speaker and a
// microphone of PipeWire); and, when network says so, the network of NCM
// alone (02 of subclass 0d, cdc_ncm, and its data interface 0a, which
// cdc_ncm takes itself): its card then goes to the network VM, without an
// address on the computer (ARCHITECTURE.md 11.6.1). Every other one, the
// other functions of class 02 (cdc_acm, RNDIS, MBIM…) included, stays
// unauthorized.
func lendServed(network bool) func(class, subclass uint8) (authorize, probe bool) {
	return func(class, subclass uint8) (bool, bool) {
		switch {
		case class == 0xff:
			return true, false
		case class == 0x01:
			return true, true
		case network && class == 0x02 && subclass == 0x0d:
			return true, true
		case network && class == 0x0a:
			return true, false
		}
		return false, false
	}
}

// lentIdentity is the device a lending was decided for, as the VM
// declared it when the person or the policy chose it: its vendor, its
// product and its serial number, empty without one.
type lentIdentity struct {
	vendor, product uint32
	serial          string
	// number is Device.number in the VM, 0 to compare what it declares.
	number uint32
}

// lendable tells whether the device busID of the computer, attached by
// vhci_hcd, is the one decided on: of a vendor that needs lending, and of
// the vendor, product and serial number of want, as the kernel of the
// computer reads them in sysfs. The VM that sends it is not trusted to send
// the device osixia-atoll-agent decided on.
func lendable(busID string, want lentIdentity) bool {
	vendor, product, serial := usbdev.Identity(usbDevices, busID)
	return slices.Contains(needsLending, vendor) && lentIdentity{vendor, product, serial, want.number} == want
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
		if m.LendSetBy != nil {
			if by := m.LendSetBy(); by != "" {
				return "désactivé " + by
			}
		}
		return "désactivé dans les réglages des stations d’accueil"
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
		if !connected || !slices.ContainsFunc(devices, func(d *usbvmv1.Device) bool {
			return d.BusId == busID && d.VendorId == l.vendor && d.ProductId == l.product && d.Serial == l.serial
		}) {
			reason := mdmjournal.ReasonUnplugged
			switch {
			case !m.connected:
				reason = mdmjournal.ReasonStopped
			case !connected: // the space closed (syncPassing)
				reason = mdmjournal.ReasonLocked
			}
			auditLendEnd(l, reason)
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
		l := &lending{port: -1, vendor: d.VendorId, product: d.ProductId, serial: d.Serial, identity: lendIdentity(d), name: lendName(d.Manufacturer + " " + d.Product)}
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
		auditLend(l, mdmjournal.DeviceRefused, mdmjournal.ReasonRules)
		return
	}
	if m.lendMode() == policy.LendAlways || m.LendMemory.Has(l.identity) {
		l.why = mdmjournal.ReasonAutomatic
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
			if l.State == LendLent {
				auditLendEnd(l, mdmjournal.ReasonRules)
			} else if l.State != LendRefused {
				auditLend(l, mdmjournal.DeviceRefused, mdmjournal.ReasonRules)
			}
			if l.State != LendRefused {
				m.endLending(busID, l)
			}
			l.Lending = Lending{State: LendRefused, Reason: m.lendRefusal()}
		case l.State == LendRefused || l.State == LendWaiting && (m.lendMode() == policy.LendAlways || m.LendMemory.Has(l.identity)):
			m.decideLending(busID, l)
		}
		changed = changed || before != l.Lending
	}
	if changed && m.Changed != nil {
		m.Changed()
	}
}

// Lend lends the device ref (agentipc.USBRef) to the computer, at the
// request of the person: a device that needs it, waiting, ignored or failed,
// as the policy allows; remember keeps it too, lent without question from
// then on.
func (m *Manager) Lend(ref string, remember bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, err := m.same(ref)
	if err != nil {
		return err
	}
	l := m.lendings[busID]
	if l == nil {
		return errors.New("Ce périphérique n’est plus branché.")
	}
	if why := m.lendRefusal(); why != "" {
		auditLend(l, mdmjournal.DeviceRefused, mdmjournal.ReasonRules)
		return fmt.Errorf("Ce périphérique ne peut pas être utilisé : %s.", why)
	}
	switch l.State {
	case LendPreparing, LendLent:
		return nil
	case LendRefused:
		auditLend(l, mdmjournal.DeviceRefused, mdmjournal.ReasonRules)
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
	l.why = mdmjournal.ReasonPerson
	m.startLending(busID, l)
	if m.Changed != nil {
		m.Changed()
	}
	return nil
}

// Unlend gives back to the VM a device lent, or leaves a device waiting
// unused, until it is plugged in again.
func (m *Manager) Unlend(ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	busID, err := m.same(ref)
	if err != nil {
		return err
	}
	l := m.lendings[busID]
	if l == nil {
		return errors.New("Ce périphérique n’est plus branché.")
	}
	switch l.State {
	case LendLent:
		auditLendEnd(l, mdmjournal.ReasonPerson)
	case LendWaiting:
		auditLend(l, mdmjournal.DeviceRefused, mdmjournal.ReasonPerson)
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
	// Publish the port at attachment, before enumeration or network setup.
	// An end either prevents the attachment or sees its port and detaches it.
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	attach := func(port int, fd uintptr, devid, speed uint32) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := vhciAttach(port, fd, devid, speed); err != nil {
			return err
		}
		l.port = port
		return nil
	}
	prepare := lendDevice
	want := lentIdentity{l.vendor, l.product, l.serial, 0}
	if d := m.listed(busID); d != nil {
		want.number = d.Number
	}
	go func() {
		defer cancel()
		cards, err := prepare(ctx, cid, busID, want, network, attach)
		m.mu.Lock()
		defer m.mu.Unlock()
		// A new attempt may already be preparing on the same bus.
		if ctx.Err() != nil {
			for _, card := range cards {
				go network.RemoveLent(context.Background(), card)
			}
			return
		}
		l.cancel = nil
		l.cards, l.net = cards, network
		if err != nil {
			m.endLending(busID, l)
			log.Printf("usbvm: %s not lent to the computer: %v", busID, err)
			l.Lending = Lending{State: LendFailed, Reason: "La préparation n’a pas abouti."}
			auditLend(l, mdmjournal.DeviceRefused, mdmjournal.ReasonFailed)
		} else {
			log.Printf("usbvm: %s lent to the computer on port %d of vhci_hcd", busID, l.port)
			l.Lending = Lending{State: LendLent}
			auditLend(l, mdmjournal.DeviceUsed, l.why)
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
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	// Its network cards leave the network VM, in the background: the card
	// itself leaves with the device.
	for _, card := range l.cards {
		go l.net.RemoveLent(context.Background(), card)
	}
	l.cards = nil
	if l.port >= 0 && (l.State == LendPreparing || l.State == LendLent) {
		if err := vhciDetach(l.port); err != nil {
			log.Printf("usbvm: %s: end of the lending: %v", busID, err)
		} else {
			log.Printf("usbvm: %s given back to the VM", busID)
		}
	}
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
		auditLendEnd(l, mdmjournal.ReasonStopped)
		m.endLending(busID, l)
		delete(m.lendings, busID)
	}
}

// lendDevice lends a device, lendTo by default; for the tests.
var lendDevice = lendTo

// lendTo asks the VM for the device busID and gives the stream to
// vhci_hcd, then, once the device attached is want (lendable), authorizes
// on the computer the device and the interfaces it serves, its network
// ones only when network takes its cards.
func lendTo(ctx context.Context, cid uint32, busID string, want lentIdentity, network LentNetwork, attach func(int, uintptr, uint32, uint32) error) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := vhciPrepare(ctx); err != nil {
		return nil, err
	}
	if network != nil {
		if err := network.PrepareLent(ctx); err != nil {
			log.Printf("usbvm: %s: no network: %v", busID, err)
			network = nil
		}
	}
	stream, err := dialVMContext(ctx, cid, &usbvmv1.HostRequest{Number: want.number, Body: &usbvmv1.HostRequest_Lend{Lend: &usbvmv1.Lend{BusId: busID}}})
	if err != nil {
		return nil, err
	}
	port, err := attachLent(ctx, stream, attach)
	if err != nil {
		return nil, err
	}
	device, err := vhciDevice(ctx, port)
	if err != nil {
		return nil, err
	}
	if !lendable(device, want) {
		return nil, fmt.Errorf("vhci-hcd: %s is not the device decided on", device)
	}
	served, err := vhciAuthorize(ctx, device, lendServed(network != nil))
	if err != nil {
		return nil, err
	}
	log.Printf("usbvm: %s is %s on the computer, classes %x served", busID, device, served)
	var cards []string
	if network != nil && (slices.Contains(served, 0x02) || slices.Contains(served, 0x0a)) {
		for _, c := range vhciCards(ctx, device, lentCardWait) {
			if err := ctx.Err(); err != nil {
				return cards, err
			}
			if err := network.AddLent(ctx, c.name, c.mac); err != nil {
				log.Printf("usbvm: %s: network card %s: %v", busID, c.name, err)
				continue
			}
			cards = append(cards, c.name)
		}
	}
	return cards, ctx.Err()
}

// Interrupt the read on cancellation. Stop the closer before passing the
// descriptor to the kernel, which keeps its own reference on success.
func attachLent(ctx context.Context, stream *os.File, attach func(int, uintptr, uint32, uint32) error) (int, error) {
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	_ = stream.SetReadDeadline(time.Now().Add(lendAnswer))
	answer, err := readLent(stream)
	if !stop() || ctx.Err() != nil {
		return -1, ctx.Err()
	}
	if err != nil {
		return -1, err
	}
	port, err := vhciFreePort(answer.Speed)
	if err != nil {
		return -1, err
	}
	if err := attach(port, stream.Fd(), answer.BusNum<<16|answer.DevNum, answer.Speed); err != nil {
		return -1, fmt.Errorf("vhci-hcd attach: %w", err)
	}
	return port, nil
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

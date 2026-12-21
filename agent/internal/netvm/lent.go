package netvm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// The network card of a device the USB VM lends to the computer, such as
// the cable of a DisplayLink dock (ARCHITECTURE.md 11.6.1): it appears on
// the computer while the VM runs, and goes as a relayed card does (relay.go)
// to a link of the VM added while it runs, again at each start, until the
// lending ends. The computer drives it without an address, IPv6 or
// NetworkManager; the rules of the relayed cards apply to it.

// lentConf keeps the network cards of the devices lent from the
// NetworkManager of the computer before they appear, by their drivers: on
// the computer, only a device lent by the USB VM has a USB network card.
var lentConf = "/run/NetworkManager/conf.d/91-osixia-atoll-lent.conf"

// lentDrivers are the drivers of the USB network cards of the docks.
var lentDrivers = []string{"cdc_ncm", "cdc_ether", "r8152", "ax88179_178a"}

// firstLentTap is the number of the link of the first card lent, after
// those the relayed cards may take: RemoveLinks removes them all.
const firstLentTap = 64

// LentCard is the card of a device lent, joined to the link Tap of the VM.
type LentCard struct {
	Relay
	Tap string
}

// PrepareLent keeps the network cards of the devices lent from the
// NetworkManager of the computer, before one appears.
func (m *Manager) PrepareLent(ctx context.Context) error {
	conf := "# osixia-atoll-agent: network cards of the devices lent by the USB VM (ARCHITECTURE.md 11.6.1)\n[keyfile]\nunmanaged-devices+="
	for i, d := range lentDrivers {
		if i > 0 {
			conf += ";"
		}
		conf += "driver:" + d
	}
	if err := m.writeFile(lentConf, []byte(conf+"\n")); err != nil {
		return err
	}
	// Without NetworkManager, nothing else drives the cards.
	if err := m.command(ctx, nmcli, "general", "reload", "conf"); err != nil {
		log.Printf("netvm: %v", err)
	}
	return nil
}

// AddLent relays the card of a device lent to a new link of the VM, at once
// while it runs, at its next start otherwise.
func (m *Manager) AddLent(ctx context.Context, card, mac string) error {
	hw, err := net.ParseMAC(mac)
	if !interfaceName.MatchString(card) || err != nil || len(hw) != 6 {
		return fmt.Errorf("lent card %q %q", card, mac)
	}
	m.mu.Lock()
	if slices.ContainsFunc(m.lent, func(l LentCard) bool { return l.Card == card }) {
		m.mu.Unlock()
		return nil
	}
	n := firstLentTap
	for slices.ContainsFunc(m.lent, func(l LentCard) bool { return l.Tap == RelayTap(n) }) {
		n++
	}
	l := LentCard{Relay: Relay{Card: card, MAC: hw.String()}, Tap: RelayTap(n)}
	m.lent = append(m.lent, l)
	m.mu.Unlock()
	r := m.rules()
	forbid := r.ForbidRelayed || r.ForbidCable
	if err := m.command(ctx, nmcli, "device", "set", card, "managed", "no"); err != nil {
		log.Printf("netvm: %v", err)
	}
	if err := m.relayCard(ctx, l.Tap, l.Relay, forbid); err != nil {
		m.RemoveLent(context.WithoutCancel(ctx), card)
		return err
	}
	// While the VM runs: at its next start, its definition has it.
	if _, err := m.Virsh(ctx, []byte(lentInterface(l, !forbid && m.cable(card))), "attach-device", m.Config.Name, "/dev/stdin", "--live"); err != nil {
		log.Printf("netvm: lent card %s not added to the running VM: %v", card, err)
	}
	log.Printf("netvm: %s (%s) of a device lent relayed on %s", card, l.MAC, l.Tap)
	return nil
}

// RemoveLent takes the card of a device lent back from the VM, its link
// removed; the card itself leaves with the lending.
func (m *Manager) RemoveLent(ctx context.Context, card string) {
	m.mu.Lock()
	i := slices.IndexFunc(m.lent, func(l LentCard) bool { return l.Card == card })
	if i < 0 {
		m.mu.Unlock()
		return
	}
	l := m.lent[i]
	m.lent = slices.Delete(m.lent, i, i+1)
	m.mu.Unlock()
	if _, err := m.Virsh(ctx, []byte(lentInterface(l, false)), "detach-device", m.Config.Name, "/dev/stdin", "--live"); err != nil {
		log.Printf("netvm: lent card %s: %v", card, err)
	}
	_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", card, "ingress")
	_ = m.command(ctx, "/usr/sbin/ip", "link", "set", "dev", card, "down")
	if err := m.command(ctx, "/usr/sbin/ip", "link", "delete", "dev", l.Tap); err != nil {
		log.Printf("netvm: %v", err)
	}
	log.Printf("netvm: %s of a device lent no longer relayed", card)
}

// lentCards are the cards of the devices lent, for the definition of the VM
// and the cables.
func (m *Manager) lentCards() []LentCard {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.lent)
}

// relayLent joins again the cards of the devices lent, after a start or a
// change of the rules.
func (m *Manager) relayLent(ctx context.Context) error {
	r := m.rules()
	var err error
	for _, l := range m.lentCards() {
		err = errors.Join(err, m.relayCard(ctx, l.Tap, l.Relay, r.ForbidRelayed || r.ForbidCable))
	}
	return err
}

// cable tells whether a cable is plugged in the card of the host.
func (m *Manager) cable(card string) bool {
	if m.Cable != nil {
		return m.Cable(card)
	}
	return cableOf(card)
}

// lentInterface is the link of the VM of a card lent, as DomainXML gives
// the relayed ones.
func lentInterface(l LentCard, up bool) string {
	state := "down"
	if up {
		state = "up"
	}
	return fmt.Sprintf("<interface type='ethernet'><mac address='%s'/><target dev='%s' managed='no'/><model type='virtio'/><link state='%s'/></interface>\n", sysvm.Escape(l.MAC), sysvm.Escape(l.Tap), state)
}

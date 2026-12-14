package netvm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// A card whose IOMMU group cannot be given to the VM stays the host's
// (ARCHITECTURE.md 11.6.3): its driver, without address, IPv6 or
// NetworkManager, and tc joining it to a link of the VM, which the VM sees
// as a card of the same MAC address. The host reads its frames at the
// driver only, never in its IP stack: less protected than a card given
// whole, it may be forbidden (Rules.ForbidRelayed).

// Relay is a card of the host relayed to the VM.
type Relay struct {
	// Card is its interface on the host, MAC its address, which the link of
	// the VM takes: the network sees the computer as before.
	Card, MAC string
}

// RelayTap is the interface of the host to the link of the VM of the i-th
// relayed card.
func RelayTap(i int) string { return fmt.Sprintf("at-nvr%d", i) }

// relayConf keeps the relayed cards from the NetworkManager of the host,
// and lists them for RemoveLinks; in /run, root's alone, gone at the next
// start of the computer.
var relayConf = "/run/NetworkManager/conf.d/90-osixia-atoll-relay.conf"

const nmcli = "/usr/bin/nmcli"

var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// RelayOf finds the interface of the card at the PCI address p, and its
// address, under sysfs: a card without interface, or with several, is
// refused.
func RelayOf(sysfs string, p sysvm.PCI) (Relay, error) {
	names, _ := filepath.Glob(filepath.Join(sysfs, "bus/pci/devices", p.String(), "net/*"))
	if len(names) != 1 {
		return Relay{}, fmt.Errorf("network card %s: want one interface, found %d", p, len(names))
	}
	card := filepath.Base(names[0])
	if !interfaceName.MatchString(card) {
		return Relay{}, fmt.Errorf("network card %s: interface %q", p, card)
	}
	b, err := os.ReadFile(filepath.Join(sysfs, "class/net", card, "address"))
	if err != nil {
		return Relay{}, err
	}
	mac, err := net.ParseMAC(strings.TrimSpace(string(b)))
	if err != nil || len(mac) != 6 {
		return Relay{}, fmt.Errorf("network card %s: address %q", p, strings.TrimSpace(string(b)))
	}
	return Relay{Card: card, MAC: mac.String()}, nil
}

// relayLinks takes the relayed cards from the NetworkManager of the host,
// then from its IP stack, and joins each to its link of the VM; forbidden,
// they are down and joined to nothing.
func (m *Manager) relayLinks(ctx context.Context) error {
	if len(m.Config.Relayed) == 0 {
		// Cards a former configuration relayed go back to the host.
		unrelay(ctx, m.command)
		return nil
	}
	conf := "# osixia-atoll-agent: cards relayed to the network VM\n[keyfile]\nunmanaged-devices+="
	for i, r := range m.Config.Relayed {
		if i > 0 {
			conf += ";"
		}
		conf += "interface-name:" + r.Card
	}
	if err := m.writeFile(relayConf, []byte(conf+"\n")); err != nil {
		return err
	}
	// Without NetworkManager, nothing else drives the cards.
	if err := m.command(ctx, nmcli, "general", "reload", "conf"); err != nil {
		log.Printf("netvm: %v", err)
	}
	forbid := m.rules().ForbidRelayed || m.rules().ForbidCable
	for i, r := range m.Config.Relayed {
		if err := m.command(ctx, nmcli, "device", "set", r.Card, "managed", "no"); err != nil {
			log.Printf("netvm: %v", err)
		}
		if err := m.relayCard(ctx, RelayTap(i), r, forbid); err != nil {
			return err
		}
	}
	return nil
}

// relayCard joins the card r of the host, out of its IP stack, to the
// interface tap of its link of the VM; forbidden, the card is down and
// joined to nothing.
func (m *Manager) relayCard(ctx context.Context, tap string, r Relay, forbid bool) error {
	if err := m.command(ctx, "/usr/sbin/ip", "link", "show", "dev", tap); err != nil {
		if err := m.command(ctx, "/usr/sbin/ip", "tuntap", "add", "dev", tap, "mode", "tap"); err != nil {
			return err
		}
	}
	for _, dev := range []string{r.Card, tap} {
		if err := m.sysctl(filepath.Join("/proc/sys/net/ipv6/conf", dev, "disable_ipv6"), "1"); err != nil {
			return err
		}
		if err := m.command(ctx, "/usr/sbin/ip", "address", "flush", "dev", dev); err != nil {
			return err
		}
	}
	if err := m.command(ctx, "/usr/sbin/ip", "link", "set", "dev", tap, "up"); err != nil {
		return err
	}
	if forbid {
		_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", r.Card, "ingress")
		return m.command(ctx, "/usr/sbin/ip", "link", "set", "dev", r.Card, "down")
	}
	if err := m.command(ctx, "/usr/sbin/ip", "link", "set", "dev", r.Card, "up"); err != nil {
		return err
	}
	for _, way := range [][2]string{{r.Card, tap}, {tap, r.Card}} {
		// As for the firewall VM: tc does not replace a matchall filter,
		// and what comes meanwhile, to an interface without address, is
		// dropped.
		_ = m.command(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", way[0], "ingress")
		if err := m.command(ctx, "/usr/sbin/tc", "qdisc", "add", "dev", way[0], "ingress"); err != nil {
			return err
		}
		if err := m.command(ctx, "/usr/sbin/tc", "filter", "add", "dev", way[0], "ingress", "matchall",
			"action", "mirred", "egress", "redirect", "dev", way[1]); err != nil {
			return err
		}
	}
	return nil
}

// unrelay gives the relayed cards listed in relayConf back to the host:
// unjoined, up, and to its NetworkManager again.
func unrelay(ctx context.Context, run func(ctx context.Context, path string, args ...string) error) error {
	var failures error
	cards, err := relayedCards(relayConf)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		log.Printf("netvm: %v", err)
		failures = errors.Join(failures, err)
	}
	for _, card := range cards {
		_ = run(ctx, "/usr/sbin/tc", "qdisc", "del", "dev", card, "ingress")
		if err := run(ctx, "/usr/sbin/ip", "link", "set", "dev", card, "up"); err != nil {
			log.Printf("netvm: %v", err)
			failures = errors.Join(failures, err)
		}
	}
	if err := os.Remove(relayConf); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("netvm: %v", err)
		failures = errors.Join(failures, err)
	}
	if err := run(ctx, nmcli, "general", "reload", "conf"); err != nil {
		log.Printf("netvm: %v", err)
		failures = errors.Join(failures, err)
	}
	for _, card := range cards {
		if err := run(ctx, nmcli, "device", "set", card, "managed", "yes"); err != nil {
			log.Printf("netvm: %v", err)
			failures = errors.Join(failures, err)
		}
	}
	return failures
}

// relayedCards reads the cards relayLinks wrote in path, refusing any
// other content.
func relayedCards(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cards []string
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line := lines.Text()
		list, ok := strings.CutPrefix(line, "unmanaged-devices+=")
		if !ok {
			continue
		}
		for spec := range strings.SplitSeq(list, ";") {
			card, ok := strings.CutPrefix(spec, "interface-name:")
			if !ok || !interfaceName.MatchString(card) {
				return cards, fmt.Errorf("%s: %q", path, spec)
			}
			cards = append(cards, card)
		}
	}
	return cards, lines.Err()
}

// relayed tells whether mac is the address of a relayed card, and whether
// it is forbidden, as a network adapter on USB is, and every card without
// cable. The caller holds m.mu.
func (m *Manager) relayed(mac string) (relayed, forbidden bool) {
	r := m.rules()
	for _, c := range m.Config.Relayed {
		if c.MAC == mac {
			return true, r.ForbidRelayed || r.ForbidCable
		}
	}
	for _, c := range m.lent {
		if c.MAC == mac {
			return true, r.ForbidRelayed || r.ForbidCable
		}
	}
	return false, slices.Contains(m.offCards(r), mac)
}

package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/godbus/dbus/v5"
	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// The settings of an Ethernet card instead of the automatic (ARCHITECTURE.md
// 11.6.3): a NetworkManager connection of that card alone, by its MAC
// address, with a fixed address, an account (802.1X), or both. osixia-atoll-agent
// checked them; the cards without stay with the connection NetworkManager
// makes by itself. The password of an account comes as for Wi-Fi, asked of
// osixia-atoll-agent when the card signs in (secrets.go).

const (
	wiredType   = "802-3-ethernet"
	wiredPrefix = "osixia-atoll-wired-"
	// Before the connection NetworkManager makes by itself for the card.
	wiredPriority = 50
)

// Reasons a card fails with when the network refuses its account.
const (
	reasonSupplicantDisconnect = 8
	reasonSupplicantFailed     = 10
)

// wiredID is the identifier of the connection of the card mac.
func wiredID(mac string) string {
	return wiredPrefix + strings.ReplaceAll(mac, ":", "")
}

// wiredSettings are those of the NetworkManager connection of w.
func wiredSettings(w *netvmv1.Wired, hostname string) map[string]map[string]dbus.Variant {
	hw, _ := net.ParseMAC(w.Mac)
	s := map[string]map[string]dbus.Variant{
		"connection": {"type": dbus.MakeVariant(wiredType), "id": dbus.MakeVariant(wiredID(w.Mac)), "autoconnect": dbus.MakeVariant(true),
			"autoconnect-priority": dbus.MakeVariant(int32(wiredPriority))},
		wiredType: {"mac-address": dbus.MakeVariant([]byte(hw))},
		"ipv4":    dhcpIPv4(hostname),
		"ipv6":    autoIPv6(hostname),
	}
	if a := w.Address; a != nil {
		s["ipv4"] = staticIPv4(a)
	}
	if e := w.Enterprise; e != nil {
		methods := phase2[e.Method]
		// As for Wi-Fi: the certificate of the server must chain to an
		// authority of the image and name the domain, so that a switch of
		// another network never receives the password.
		s["802-1x"] = map[string]dbus.Variant{
			"eap":                 dbus.MakeVariant([]string{methods[0]}),
			"phase2-auth":         dbus.MakeVariant(methods[1]),
			"identity":            dbus.MakeVariant(strings.TrimSpace(e.Identity)),
			"password-flags":      dbus.MakeVariant(agentOwned),
			"ca-cert":             dbus.MakeVariant(append([]byte("file://"+authorities), 0)),
			"domain-suffix-match": dbus.MakeVariant(e.Domain),
		}
	}
	return s
}

// staticIPv4 is the fixed address a, checked by osixia-atoll-agent, for
// NetworkManager, the same for a card and a Wi-Fi network.
func staticIPv4(a *netvmv1.Static) map[string]dbus.Variant {
	p, _ := netip.ParsePrefix(a.Address)
	ipv4 := map[string]dbus.Variant{
		"method":       dbus.MakeVariant("manual"),
		"address-data": dbus.MakeVariant([]map[string]dbus.Variant{{"address": dbus.MakeVariant(p.Addr().String()), "prefix": dbus.MakeVariant(uint32(p.Bits()))}}),
	}
	if a.Gateway != "" {
		ipv4["gateway"] = dbus.MakeVariant(a.Gateway)
	}
	// In the order of the network: the bytes of the address as they are.
	var dns []uint32
	for _, r := range a.Resolvers {
		b := netip.MustParseAddr(r).As4()
		dns = append(dns, binary.NativeEndian.Uint32(b[:]))
	}
	if len(dns) > 0 {
		ipv4["dns"] = dbus.MakeVariant(dns)
	}
	return ipv4
}

// wiredConnections are the connections of the cards by identifier.
func (m *manager) wiredConnections() map[string]dbus.ObjectPath {
	var paths []dbus.ObjectPath
	if m.conn.Object(nmName, settingsPath).Call(nmSettings+".ListConnections", 0).Store(&paths) != nil {
		return nil
	}
	list := map[string]dbus.ObjectPath{}
	for _, p := range paths {
		var s map[string]map[string]dbus.Variant
		if m.conn.Object(nmName, p).Call(nmConnection+".GetSettings", 0).Store(&s) != nil {
			continue
		}
		if id := value[string](s["connection"], "id"); value[string](s["connection"], "type") == wiredType && strings.HasPrefix(id, wiredPrefix) {
			list[id] = p
		}
	}
	return list
}

// applyWired makes NetworkManager hold the connections of the cards of c,
// and returns the cards whose connection changed, to join again. The caller
// holds m.mu.
func (m *manager) applyWired(c *netvmv1.Config) (map[string]bool, error) {
	want := map[string]*netvmv1.Wired{}
	for _, w := range c.Wired {
		want[wiredID(w.Mac)] = w
	}
	changed := map[string]bool{}
	for id, path := range m.wiredConnections() {
		if w, ok := want[id]; ok && proto.Equal(w, m.givenWired[id]) && c.DhcpHostname == m.hostname() {
			continue
		}
		if err := m.conn.Object(nmName, path).Call(nmConnection+".Delete", 0).Err; err != nil {
			return changed, fmt.Errorf("connection %s: %w", id, err)
		}
		if old := m.givenWired[id]; old != nil {
			changed[old.Mac] = true
			delete(m.wiredRefused, old.Mac)
		}
		delete(m.givenWired, id)
		delete(m.secrets, id)
	}
	for id, w := range want {
		if _, ok := m.givenWired[id]; ok {
			continue
		}
		var path dbus.ObjectPath
		var result map[string]dbus.Variant
		if err := m.conn.Object(nmName, settingsPath).Call(nmSettings+".AddConnection2", 0, wiredSettings(w, c.DhcpHostname), uint32(addConnectionInMemory), map[string]dbus.Variant{}).Store(&path, &result); err != nil {
			return changed, fmt.Errorf("connection %s: %w", id, err)
		}
		m.givenWired[id] = proto.Clone(w).(*netvmv1.Wired)
		changed[w.Mac] = true
		delete(m.wiredRefused, w.Mac)
	}
	return changed, nil
}

// joinWired makes the card d join the network again with its connection,
// or the one NetworkManager makes, once its settings changed.
func (m *manager) joinWired(d device) {
	connection := dbus.ObjectPath("/")
	if p, ok := m.wiredConnections()[wiredID(d.mac)]; ok {
		connection = p
	}
	if err := m.conn.Object(nmName, nmPath).Call(nmName+".ActivateConnection", 0, connection, d.path, dbus.ObjectPath("/")).Err; err != nil {
		log.Printf("Ethernet %s: %v", d.mac, err)
	}
}

// accountRefused tells whether the card d, which signs in with an account,
// failed because the network refused it; kept until its settings change or
// it connects. The caller holds m.mu.
func (m *manager) accountRefused(d device) bool {
	w := m.givenWired[wiredID(d.mac)]
	switch {
	case w == nil || w.Enterprise == nil || d.state == deviceActivated:
		delete(m.wiredRefused, d.mac)
	case d.state == deviceFailed && (d.reason == reasonNoSecrets || d.reason == reasonSupplicantDisconnect ||
		d.reason == reasonSupplicantFailed || d.reason == reasonSupplicantTimeout):
		m.wiredRefused[d.mac] = true
	}
	return m.wiredRefused[d.mac]
}

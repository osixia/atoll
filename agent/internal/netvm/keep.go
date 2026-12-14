package netvm

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
)

// One memory of the Wi-Fi and of the cables, whoever holds the cards
// (ARCHITECTURE.md 11.6.4): the store of the network VM. While the computer
// holds them, a change the person makes there is kept in it too
// (KeepWiFi, KeepEthernet); given back to the computer, at a change of
// holder or a stop of osixia-atoll-agent, the cards find there the Wi-Fi and the
// cables as the person left them (handBack), before NetworkManager uses
// them.

// keepMu serializes the changes of the store made without a network VM.
var keepMu sync.Mutex

// KeepWiFi keeps the Wi-Fi on or off among the settings of the person in
// files, while the computer holds the cards.
func KeepWiFi(files personaldir.Files, enabled bool) error {
	return keepPersonal(files, func(c *netvmv1.Config) { c.WifiEnabled = enabled })
}

// KeepEthernet keeps the cable of the card mac on or off among the settings
// of the person in files, while the computer holds the cards.
func KeepEthernet(files personaldir.Files, mac string, enabled bool) error {
	mac = strings.ToLower(mac)
	if err := macs([]string{mac}); err != nil {
		return errors.New("Prise réseau inconnue.")
	}
	return keepPersonal(files, func(c *netvmv1.Config) {
		list := c.EthernetDisabled[:0:0]
		for _, m := range c.EthernetDisabled {
			if m != mac {
				list = append(list, m)
			}
		}
		if !enabled {
			list = append(list, mac)
		}
		c.EthernetDisabled = list
	})
}

// handBack gives the computer, before it gets the cards again, the Wi-Fi
// as the person left it, then turns off the cables she turned off, each
// once its card is back (cablesOff). A failure is noted only: the cards go
// back all the same, the computer keeping its own state.
func (m *Manager) handBack(ctx context.Context) {
	m.mu.Lock()
	m.load()
	wifi, off := m.config.WifiEnabled && !m.rules().ForbidWiFi, append([]string{}, m.config.EthernetDisabled...)
	m.mu.Unlock()
	state := "off"
	if wifi {
		state = "on"
	}
	if err := m.command(ctx, nmcli, "radio", "wifi", state); err != nil {
		log.Printf("netvm: Wi-Fi of the computer %s: %v", state, err)
	}
	if len(off) > 0 {
		go m.cablesOff(context.WithoutCancel(ctx), off)
	}
}

// cardsBack bounds the wait for the cards given back to the computer.
var cardsBack = 15 * time.Second

// cablesOff turns off on the computer the cables of the cards off, by their
// MAC address, as each card comes back to it: NetworkManager no longer
// joins them, until the person turns them on. One back before may join for
// a moment, a limit written in ARCHITECTURE.md.
func (m *Manager) cablesOff(ctx context.Context, off []string) {
	deadline := time.Now().Add(cardsBack)
	left := map[string]bool{}
	for _, mac := range off {
		left[strings.ToLower(mac)] = true
	}
	for len(left) > 0 && time.Now().Before(deadline) {
		for mac, card := range hostCards() {
			if !left[mac] {
				continue
			}
			delete(left, mac)
			if err := m.command(ctx, nmcli, "device", "set", card, "autoconnect", "no"); err != nil {
				log.Printf("netvm: cable of %s: %v", card, err)
			}
			if err := m.command(ctx, nmcli, "device", "disconnect", card); err != nil {
				log.Printf("netvm: cable of %s: %v", card, err)
			}
		}
		if len(left) > 0 {
			time.Sleep(250 * time.Millisecond)
		}
	}
}

// sysNet is where the computer lists its network cards.
var sysNet = "/sys/class/net"

// hostCards gives the network cards of the computer by MAC address.
func hostCards() map[string]string {
	cards := map[string]string{}
	entries, _ := os.ReadDir(sysNet)
	for _, e := range entries {
		address, err := os.ReadFile(filepath.Join(sysNet, e.Name(), "address"))
		if err == nil {
			cards[strings.ToLower(strings.TrimSpace(string(address)))] = e.Name()
		}
	}
	return cards
}

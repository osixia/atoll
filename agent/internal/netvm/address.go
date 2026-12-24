package netvm

import (
	"errors"
	"io/fs"
	"log"
	"slices"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/policy"
)

// The fixed addresses the MDM gives this computer (policy fixedAddresses,
// ARCHITECTURE.md 9.5), which the rules carry. They are never written among
// the settings of the person: the VM alone receives them (given), so that
// what the person entered comes back once the MDM gives none, unless it
// locked the setting for everyone (ClearAddresses).

// OrgAddress is one of them, checked by the policy, for one card, any card
// or one Wi-Fi network of the organisation. Without protobuf: rules compare
// by reflection.
type OrgAddress struct {
	Card      string
	AnyCard   bool
	SSID      string
	Address   string
	Gateway   string
	Resolvers []string
	Imposed   bool
}

func (a *OrgAddress) static() *netvmv1.Static {
	return &netvmv1.Static{Address: a.Address, Gateway: a.Gateway, Resolvers: slices.Clone(a.Resolvers)}
}

// Messages of a refusal, by the organisation or whoever forbids to enter an
// address.
var (
	ErrAddressImposed = errors.New("Cette adresse est réglée " + policy.SetByOrganization + " : elle ne se change pas ici.")
	ErrNoOwnAddress   = errors.New(noOwnAddressText(policy.SetByAdministrator))
)

func noOwnAddressText(by string) string {
	return "La saisie d’une adresse fixe est interdite " + by + "."
}

// cardAddress is the address given for the card mac: its own, else the one
// for any card; nil for none.
func (r Rules) cardAddress(mac string) *OrgAddress {
	var any *OrgAddress
	for i := range r.Addresses {
		switch a := &r.Addresses[i]; {
		case a.Card != "" && a.Card == mac:
			return a
		case a.AnyCard:
			any = a
		}
	}
	return any
}

// wifiAddress is the address given for the Wi-Fi network ssid, one of the
// organisation; nil for none.
func (r Rules) wifiAddress(ssid []byte) *OrgAddress {
	if len(ssid) == 0 || r.orgWiFi(ssid) == nil {
		return nil
	}
	for i := range r.Addresses {
		if r.Addresses[i].SSID == string(ssid) {
			return &r.Addresses[i]
		}
	}
	return nil
}

// address is the fixed address to use, nil for the automatic, and whether it
// is given, from the MDM: what it imposes, else what the person entered or
// the automatic they went back to, when they may, else what it proposes.
func (r Rules) address(given *OrgAddress, own *netvmv1.Static, automatic bool) (*netvmv1.Static, bool) {
	if given != nil && (given.Imposed || r.NoOwnAddress || own == nil && !automatic) {
		return given.static(), true
	}
	if r.NoOwnAddress {
		return nil, false
	}
	return own, false
}

// addressRefusal tells why the person may not change the address where given
// is given, nil when they may.
func (r Rules) addressRefusal(given *OrgAddress) error {
	switch {
	case given != nil && given.Imposed:
		return ErrAddressImposed
	case r.NoOwnAddress:
		return policy.Refused(ErrNoOwnAddress, r.NoOwnAddressBy, noOwnAddressText(r.NoOwnAddressBy))
	}
	return nil
}

// giveAddresses puts in c, as the VM will receive it, the addresses in force
// under the rules r; cards are those the VM has. An address for a card not
// there goes with c too, for when it is plugged in, as long as there is room.
func giveAddresses(c *netvmv1.Config, r Rules, cards []string) {
	for _, n := range c.Connections {
		n.Address, _ = r.address(r.wifiAddress(n.Ssid), n.Address, n.Automatic)
		n.Automatic = false
	}
	macs := slices.Clone(cards)
	for _, a := range r.Addresses {
		if a.Card != "" {
			macs = append(macs, a.Card)
		}
	}
	for _, mac := range macs {
		if r.cardAddress(mac) != nil && !slices.ContainsFunc(c.Wired, func(w *netvmv1.Wired) bool { return w.Mac == mac }) {
			c.Wired = append(c.Wired, &netvmv1.Wired{Mac: mac})
		}
	}
	for _, w := range c.Wired {
		w.Address, _ = r.address(r.cardAddress(w.Mac), w.Address, w.Automatic)
		w.Automatic = false
	}
	c.Wired = slices.DeleteFunc(c.Wired, func(w *netvmv1.Wired) bool { return w.Enterprise == nil && w.Address == nil })
	if len(c.Wired) > maxEthernet {
		// The cards there first.
		slices.SortStableFunc(c.Wired, func(a, b *netvmv1.Wired) int {
			return rank(cards, a.Mac) - rank(cards, b.Mac)
		})
		c.Wired = c.Wired[:maxEthernet]
	}
}

func rank(cards []string, mac string) int {
	if slices.Contains(cards, mac) {
		return 0
	}
	return 1
}

// keepAddresses gives the VM its configuration again when it reports a card
// an address is given for and it was not told: plugged in since. Until then,
// a card without an address of its own asks the network for one.
func (m *Manager) keepAddresses() {
	r := m.rules()
	if len(r.Addresses) == 0 {
		return
	}
	m.mu.Lock()
	fresh := slices.ContainsFunc(m.cards, func(mac string) bool {
		return r.cardAddress(mac) != nil && !slices.Contains(m.givenCards, mac)
	})
	var c *netvmv1.Config
	port := m.port
	if fresh && port != nil && m.config != nil {
		m.config = proto.Clone(m.config).(*netvmv1.Config)
		m.config.Generation++
		c = m.config
	}
	m.mu.Unlock()
	if c == nil {
		return
	}
	if err := m.send(port, &netvmv1.HostMessage{Body: &netvmv1.HostMessage_Config{Config: m.sent(c)}}); err != nil {
		log.Printf("netvm: address of a card not given: %v", err)
	}
}

// ClearAddresses removes from files, the space of a person, the fixed
// addresses they entered, and their choice of the automatic: every one, or
// those where one of given stands. It tells whether there was any. Before
// Reload.
func ClearAddresses(files personaldir.Files, every bool, given []policy.FixedAddress) (bool, error) {
	// Not read is not cleared (keepPersonal takes it for none).
	if _, err := files.Read(personalFile, maxStore); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	r := Rules{}
	for _, a := range given {
		r.Addresses = append(r.Addresses, OrgAddress{Card: a.Card, AnyCard: a.AnyCard, SSID: a.WiFi})
	}
	cleared := false
	err := keepPersonal(files, func(c *netvmv1.Config) {
		for _, n := range c.Connections {
			named := slices.ContainsFunc(r.Addresses, func(a OrgAddress) bool { return a.SSID == string(n.Ssid) })
			if (every || named) && (n.Address != nil || n.Automatic) {
				n.Address, n.Automatic, cleared = nil, false, true
			}
		}
		c.Wired = slices.DeleteFunc(c.Wired, func(w *netvmv1.Wired) bool {
			if (every || r.cardAddress(w.Mac) != nil) && (w.Address != nil || w.Automatic) {
				w.Address, w.Automatic, cleared = nil, false, true
			}
			return w.Address == nil && w.Enterprise == nil && !w.Automatic
		})
	})
	return cleared, err
}

package policy

import (
	"errors"
	"net/url"
	"strings"
)

// The rights on the private networks (VPN) of the computer
// (ARCHITECTURE.md 8), beside the options of osixia-atoll-agent, which bound them
// first: create, change and delete them; give them to islets, and the
// network of each islet (local network, Wi-Fi, cable, through its private
// networks only); connect or cut them. A decision of security: osixia-atoll-agent
// refuses what the policy imposes off. Only imposed counts, a right
// proposed being no right.

// VPNRights are the rights of the person on the private networks.
type VPNRights struct {
	Manage  bool `json:"manage"`
	Assign  bool `json:"assign"`
	Connect bool `json:"connect"`
}

func (a VPNRights) Harden(b VPNRights) VPNRights {
	return VPNRights{Manage: a.Manage && b.Manage, Assign: a.Assign && b.Assign, Connect: a.Connect && b.Connect}
}

func (a VPNRights) Within(floor VPNRights) bool { return a.Harden(floor) == a }

// VPNRightsNow gives the rights the policy leaves: all, but those it imposes
// off.
func (p Policy) VPNRightsNow() VPNRights {
	if v := fold(p.VPN, p.Imposed); v != nil && v.Imposed {
		return v.Value
	}
	return VPNRights{Manage: true, Assign: true, Connect: true}
}

// NetworkKinds are the kinds of networks the computer may join, the
// network VM keeping off the others: a decision of security, as VPNRights,
// osixia-atoll-agent keeping it; only imposed counts.
type NetworkKinds struct {
	// OpenWiFi: the Wi-Fi networks without password.
	OpenWiFi bool `json:"openWifi"`
	// WeakWiFi: those of weak security, WPA or WPA2 with TKIP; WEP is never
	// joined.
	WeakWiFi bool `json:"weakWifi"`
	// OnlyOrgWiFi: the computer joins the Wi-Fi networks of the
	// organisation alone (wifiNetworks), recognised by their name, which
	// anyone may broadcast: an open one is no proof of where the computer
	// is (ARCHITECTURE.md 9). The one kind said in the negative, so that a
	// policy written without it forbids nothing more.
	OnlyOrgWiFi bool `json:"onlyOrgWifi,omitempty"`
	// RelayedCards: the Ethernet cards the computer relays to the network
	// VM, their IOMMU group not given whole, and the network adapters on
	// USB: less protected.
	RelayedCards bool `json:"relayedCards"`
}

func (a NetworkKinds) Harden(b NetworkKinds) NetworkKinds {
	return NetworkKinds{OpenWiFi: a.OpenWiFi && b.OpenWiFi, WeakWiFi: a.WeakWiFi && b.WeakWiFi, OnlyOrgWiFi: a.OnlyOrgWiFi || b.OnlyOrgWiFi, RelayedCards: a.RelayedCards && b.RelayedCards}
}

func (a NetworkKinds) Within(floor NetworkKinds) bool { return a.Harden(floor) == a }

// NetworkKindsNow gives the kinds of networks the policy leaves: all, but
// those it imposes off.
func (p Policy) NetworkKindsNow() NetworkKinds {
	if v := fold(p.NetworkKinds, p.Imposed); v != nil && v.Imposed {
		return v.Value
	}
	return NetworkKinds{OpenWiFi: true, WeakWiFi: true, RelayedCards: true}
}

// CaptivePortal is the captive portal test of the computer (ARCHITECTURE.md
// 9.4): a plain HTTP address, without an account, and its exact answer when
// nothing intercepts the traffic; an empty address, no test, no portal then
// detected. Of the computer only.
type CaptivePortal struct {
	URL    string `json:"url"`
	Answer string `json:"answer,omitempty"`
}

// The test of Atoll, without one in the policy.
const (
	DefaultPortalURL    = "http://detectportal.firefox.com/success.txt"
	DefaultPortalAnswer = "success"
)

// Bounds of the captive portal test, those of the network VM.
const (
	maxPortalURL    = 512
	maxPortalAnswer = 256
)

// Validate checks the test as the network VM does.
func (c CaptivePortal) Validate() error {
	if c.URL == "" {
		if c.Answer != "" {
			return errors.New("test du portail : réponse sans adresse")
		}
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || len(c.URL) > maxPortalURL || u.Scheme != "http" || u.Host == "" || u.User != nil || !plainASCII(c.URL) {
		return errors.New("test du portail : adresse invalide, une adresse http:// sans compte")
	}
	if strings.TrimSpace(c.Answer) == "" || len(c.Answer) > maxPortalAnswer || !plainASCII(c.Answer) {
		return errors.New("test du portail : réponse invalide")
	}
	return nil
}

// plainASCII: printable ASCII and spaces only.
func plainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// CaptivePortalNow gives the captive portal test that applies: that of the
// policy, else that of Atoll.
func (p Policy) CaptivePortalNow() CaptivePortal {
	if p.CaptivePortal != nil {
		return *p.CaptivePortal
	}
	return CaptivePortal{URL: DefaultPortalURL, Answer: DefaultPortalAnswer}
}

// PortalPagesAllowed tells whether the page of a captive portal may open:
// yes, but where the policy imposes it off. A proposed off forbids nothing.
// The detection of a portal is not reliable: a network may fool it, so this
// keeps the page from opening, not the computer from joining a network
// behind a portal (ARCHITECTURE.md 9.4).
func (p Policy) PortalPagesAllowed() bool {
	v := fold(p.PortalPages, p.Imposed)
	return v == nil || !v.Imposed || bool(v.Value)
}

// Radios are the Wi-Fi, the cables and the Bluetooth the policy leaves the
// computer: all, but those it imposes off; a proposed off forbids nothing,
// the person turning them on and off as she goes.
type Radios struct {
	WiFi, Cable, Bluetooth bool
}

// RadiosNow gives the radios the policy leaves.
func (p Policy) RadiosNow() Radios {
	allowed := func(s *Setting[Permission]) bool {
		v := fold(s, p.Imposed)
		return v == nil || !v.Imposed || bool(v.Value)
	}
	return Radios{WiFi: allowed(p.WiFi), Cable: allowed(p.Cable), Bluetooth: allowed(p.Bluetooth)}
}

// AirplaneImposed tells whether the policy imposes the airplane mode: the
// Wi-Fi and the Bluetooth both off.
func (r Radios) AirplaneImposed() bool { return !r.WiFi && !r.Bluetooth }

package hostsettings

import (
	"context"
	"errors"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/settings"
)

// A fixed address and an account (802.1X) for an Ethernet card, only with
// the network VM, whose agent checks and keeps them (ARCHITECTURE.md
// 11.6.3). NetworkManager of the host keeps its own settings, which the
// interface does not change.
var errNoWiredSettings = errors.New("Cet ordinateur ne permet pas encore de régler ses prises réseau.")

func (h *Host) SetEthernetAddress(name string, address *settings.EthernetAddress) error {
	wired := &agentv1.WiredSettings{Automatic: address == nil}
	if address != nil {
		wired.Address = &agentv1.WiredAddress{Address: address.Address, Mask: address.Mask, Gateway: address.Gateway, Resolvers: slices.Clone(address.DNS)}
	}
	return h.configure(name, wired)
}

func (h *Host) SetEthernetLogin(name string, login *settings.EnterpriseLogin) error {
	wired := &agentv1.WiredSettings{ForgetLogin: login == nil}
	if login != nil {
		if err := login.Check(); err != nil {
			return err
		}
		wired.Enterprise = &agentv1.EnterpriseLogin{Method: cardsMethods[login.Method], Identity: login.Identity, Password: login.Password, Domain: login.Domain}
	}
	return h.configure(name, wired)
}

// SetWiFiAddress gives the saved Wi-Fi network id, its name in hexadecimal,
// a fixed address, or the automatic back (nil).
func (h *Host) SetWiFiAddress(id string, address *settings.EthernetAddress) error {
	ssid, err := ssidOf(id)
	if err != nil {
		return err
	}
	wired := &agentv1.WiredSettings{Automatic: address == nil}
	if address != nil {
		wired.Address = &agentv1.WiredAddress{Address: address.Address, Mask: address.Mask, Gateway: address.Gateway, Resolvers: slices.Clone(address.DNS)}
	}
	ok, err := h.onCards(func(ctx context.Context, c Cards) error { return c.ConfigureWiFi(ctx, ssid, wired) })
	if !ok {
		return errNoWiredSettings
	}
	return err
}

// configure asks the agent for the settings of the card name, its MAC
// address.
func (h *Host) configure(name string, wired *agentv1.WiredSettings) error {
	ok, err := h.onCards(func(ctx context.Context, c Cards) error { return c.ConfigureEthernet(ctx, name, wired) })
	if !ok {
		return errNoWiredSettings
	}
	return err
}

// wiredStatus says the state of an Ethernet card of the network VM, its
// settings first.
func wiredStatus(e *agentv1.EthernetCard) string {
	switch {
	case e.Forbidden:
		return "Non autorisée sur cet ordinateur"
	case !e.Carrier:
		return "Câble débranché"
	case !e.Enabled:
		return "Désactivé"
	case e.Refused && e.Certificate:
		return "Ce réseau a refusé cet ordinateur. Prévenez l’administrateur."
	case e.Refused:
		return "Identifiant refusé par ce réseau"
	case e.Connected && e.Unreachable:
		return "Adresse fixe : pas d’accès à Internet par ce réseau"
	case e.Connected && e.Address != nil:
		status := "Connecté · adresse fixe " + e.Address.Address
		if e.AddressGiven {
			status += " réglée " + policy.SetByOrganization
		}
		return status
	case e.Connected:
		return "Connecté"
	case e.NoAddress && e.Certificate:
		return "Ce réseau n’a pas encore accepté cet ordinateur. Prévenez l’administrateur."
	case e.Certificate:
		return "Connexion…"
	case e.NoAddress:
		return "Branchée, mais ce réseau ne donne pas d’adresse automatiquement"
	case e.Identity != "":
		return "Connexion avec votre identifiant…"
	}
	return "Déconnecté"
}

// wiredAddress is what the interface shows of a fixed address.
func wiredAddress(a *agentv1.WiredAddress) *settings.EthernetAddress {
	if a == nil {
		return nil
	}
	return &settings.EthernetAddress{Address: a.Address, Mask: a.Mask, Gateway: a.Gateway, DNS: slices.Clone(a.Resolvers)}
}

package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// The rules the administrator fixes for the whole computer, where each
// belongs in the pages, in the administrator mode (ARCHITECTURE.md
// 8.2): what the computer may use, never a value of the
// moment. Forbidden, a rule is imposed off in the policy;
// allowed, it leaves the policy, the person choosing again. osixia-atoll-agent alone
// accepts the change, in the administrator mode, and checks it again.

var errUnknownRule = errors.New("Cette règle n’existe pas.")

// SetPolicyRule allows or forbids rule on this computer: wifi, cable,
// bluetooth; microphone, speakers, usb, camera; fileSending,
// clipboardSending; isletChanges, isletCopies, isletResets,
// isletRemovals; isletSecureBoot; openWifi, weakWifi, otherWifi, relayedCards; portalPages; vpnManage, vpnAssign,
// vpnConnect.
func (p *API) SetPolicyRule(rule string, allowed bool) error {
	a := p.app
	if a.Agent == nil {
		return errors.New("Le service Osixia Atoll ne répond pas.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	current, err := a.Agent.ReadPolicy(ctx)
	if err != nil {
		return err
	}
	next, err := withRule(current, rule, allowed)
	if err != nil {
		return err
	}
	if err := a.Agent.SetPolicy(ctx, next); err != nil {
		return err
	}
	a.readDocumentsAgain(ctx)
	a.publishAll()
	return nil
}

// withRule gives p with rule allowed or forbidden.
func withRule(p policy.Policy, rule string, allowed bool) (policy.Policy, error) {
	permission := func(s **policy.Setting[policy.Permission]) {
		if allowed {
			*s = nil
		} else {
			*s = &policy.Setting[policy.Permission]{Value: false, Imposed: true}
		}
	}
	switch rule {
	case "securityKey":
		// Forbidding any other code imposes the security key.
		if allowed {
			p.SecurityKey = nil
		} else {
			p.SecurityKey = &policy.Setting[bool]{Value: true, Imposed: true}
		}
	case "isletSecureBoot":
		// Forbidding to start without it imposes Secure Boot on every
		// Linux islet (ARCHITECTURE.md 11.1).
		if allowed {
			p.IsletSecureBoot = nil
		} else {
			p.IsletSecureBoot = &policy.Setting[bool]{Value: true, Imposed: true}
		}
	case "prepareUpdateKey":
		// The person never chooses it: allowed is its absence.
		if allowed {
			p.PrepareUpdateKey = nil
		} else {
			p.PrepareUpdateKey = &policy.Setting[bool]{Value: false, Imposed: true}
		}
	case "wifi":
		permission(&p.WiFi)
	case "cable":
		permission(&p.Cable)
	case "bluetooth":
		permission(&p.Bluetooth)
	case "microphone":
		permission(&p.Microphone)
	case "speakers":
		permission(&p.Speakers)
	case "isletChanges":
		permission(&p.IsletChanges)
	case "isletCopies":
		permission(&p.IsletCopies)
	case "isletResets":
		permission(&p.IsletResets)
	case "isletRemovals":
		permission(&p.IsletRemovals)
	case "fileSending":
		sending(&p.FileSending, allowed)
	case "clipboardSending":
		sending(&p.ClipboardSending, allowed)
	case "usb":
		permission(&p.USB)
	case "camera":
		permission(&p.Camera)
	case "portalPages":
		permission(&p.PortalPages)
	case "openWifi", "weakWifi", "relayedCards", "otherWifi":
		k := p.NetworkKindsNow()
		switch rule {
		case "openWifi":
			k.OpenWiFi = allowed
		case "weakWifi":
			k.WeakWiFi = allowed
		case "otherWifi":
			k.OnlyOrgWiFi = !allowed
		default:
			k.RelayedCards = allowed
		}
		p.NetworkKinds = &policy.Setting[policy.NetworkKinds]{Value: k, Imposed: true}
		if k == (policy.NetworkKinds{OpenWiFi: true, WeakWiFi: true, RelayedCards: true}) {
			p.NetworkKinds = nil
		}
	case "vpnManage", "vpnAssign", "vpnConnect":
		v := p.VPNRightsNow()
		switch rule {
		case "vpnManage":
			v.Manage = allowed
		case "vpnAssign":
			v.Assign = allowed
		default:
			v.Connect = allowed
		}
		p.VPN = &policy.Setting[policy.VPNRights]{Value: v, Imposed: true}
		if v == (policy.VPNRights{Manage: true, Assign: true, Connect: true}) {
			p.VPN = nil
		}
	default:
		return p, errUnknownRule
	}
	return p, nil
}

// sending forbids the sends of s, imposed closed, or allows them again: the
// rule leaves the policy, unless it bounds them otherwise (islets, links,
// size), kept then, open.
func sending(s **policy.Setting[policy.Sending], allowed bool) {
	var v policy.Sending
	imposed := !allowed
	if *s != nil {
		v, imposed = (*s).Value, (*s).Imposed || !allowed
	}
	v.Enabled = allowed
	if allowed && len(v.NoSend)+len(v.NoReceive)+len(v.OpenURLs) == 0 && v.MaxBytes == 0 {
		*s = nil
		return
	}
	*s = &policy.Setting[policy.Sending]{Value: v, Imposed: imposed}
}

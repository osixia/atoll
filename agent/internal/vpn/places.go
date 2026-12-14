package vpn

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// The private networks and the remote connections are what is stored and
// shown (ARCHITECTURE.md 9, « Réseaux privés et accès à distance »). The
// engines apply effective connections derived from them, one per path:
//
//   - a remote connection, with the destinations, DNS, domains, page and
//     uses of its private network when it leads to one, directly on site
//     (REACH_OFFICE_DIRECT) when the network has « Accès sur place »;
//   - a private network without remote connection, with « Accès sur place »:
//     on site only (REACH_OFFICE_ONLY), under the identifier of the network.
//
// A private network without path has no use: nothing would carry it.

// validatePlace checks what a private network says by itself; what its path
// asks of its page is checked on its effective connection.
func validatePlace(p *agentv1.Place) error {
	if p == nil || strings.TrimSpace(p.Name) != p.Name || p.Name == "" || !utf8.ValidString(p.Name) || utf8.RuneCountInString(p.Name) > 64 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_NAME, "Donnez un nom de 64 caractères au plus à ce réseau privé.")
	}
	if len(p.AllowedIps) == 0 || len(p.AllowedIps) > 64 || len(p.Dns) > 4 {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ALLOWED_IPS, "Indiquez les destinations de ce réseau privé, 64 au plus, et 4 serveurs DNS au plus.")
	}
	for _, a := range p.AllowedIps {
		prefix, err := netip.ParsePrefix(a)
		if err != nil || !prefix.Addr().Is4() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ALLOWED_IPS, "Une destination de ce réseau privé est invalide.")
		}
	}
	page := pageOf(p)
	if err := validateNames(page); err != nil {
		return err
	}
	return validateReach(page)
}

// pageOf is the page, destinations and names of p, as a connection that
// works everywhere, for the checks they make alone.
func pageOf(p *agentv1.Place) *agentv1.Vpn {
	return &agentv1.Vpn{Name: p.Name, AllowedIps: p.AllowedIps, Dns: p.Dns, DnsDomains: p.DnsDomains,
		ProbeUrl: p.ProbeUrl, ProbeText: p.ProbeText, ProbeSigner: p.ProbeSigner, ProbeFingerprint: p.ProbeFingerprint,
		ProbeKey: p.ProbeKey, ProbeAddress: p.ProbeAddress}
}

// leading is the remote connection that leads to the private network id.
func leading(state *agentv1.StoredState, id string) *agentv1.Vpn {
	for _, v := range state.Vpns {
		if v.Place == id {
			return v
		}
	}
	return nil
}

func placeOf(state *agentv1.StoredState, id string) *agentv1.Place {
	for _, p := range state.Places {
		if p.Id == id {
			return p
		}
	}
	return nil
}

// effective derives the connections the engines apply from state, keeping
// the state of the links of previous, by identifier. Each is checked as
// the engines need it.
func effective(state *agentv1.StoredState, previous []*agentv1.Vpn, running func(env string) bool) ([]*agentv1.Vpn, error) {
	before := map[string]*agentv1.Vpn{}
	for _, e := range previous {
		before[e.Id] = e
	}
	out := []*agentv1.Vpn{}
	add := func(e *agentv1.Vpn) error {
		e.Link, e.Failure, e.Probe = "off", "", ""
		if old := before[e.Id]; old != nil && old.Reach == e.Reach && old.ProbeUrl == e.ProbeUrl {
			e.Link, e.Failure, e.Probe = old.Link, old.Failure, old.Probe
		}
		e.Enabled = Wanted(e)
		// Its tunnel stays down while no running environment uses it.
		e.Idle = !slices.ContainsFunc(e.Uses, func(u *agentv1.Use) bool { return (u.Required || u.On) && running(u.Environment) })
		if err := Validate(e); err != nil {
			return fmt.Errorf("%s : %w", e.Name, err)
		}
		out = append(out, e)
		return nil
	}
	for _, v := range state.Vpns {
		// One of the organisation waits for its address, outside the tunnels.
		if pending(v) {
			continue
		}
		e := proto.Clone(v).(*agentv1.Vpn)
		e.Reach, e.ProbeUrl, e.ProbeText, e.ProbeSigner, e.ProbeFingerprint, e.ProbeKey, e.ProbeAddress = agentv1.Reach_REACH_UNSPECIFIED, "", "", "", "", "", ""
		if v.Place != "" {
			p := placeOf(state, v.Place)
			if p == nil {
				return nil, errors.New("Réseau privé inconnu.")
			}
			e.AllowedIps, e.Dns, e.DnsDomains, e.Uses = slices.Clone(p.AllowedIps), slices.Clone(p.Dns), slices.Clone(p.DnsDomains), cloneUses(p.Uses)
			e.ProbeUrl, e.ProbeText, e.ProbeSigner, e.ProbeFingerprint = p.ProbeUrl, p.ProbeText, p.ProbeSigner, p.ProbeFingerprint
			e.ProbeKey, e.ProbeAddress = p.ProbeKey, p.ProbeAddress
			if p.OnSite {
				e.Reach = agentv1.Reach_REACH_OFFICE_DIRECT
			}
		}
		if err := add(e); err != nil {
			return nil, err
		}
	}
	for _, p := range state.Places {
		if leading(state, p.Id) != nil {
			continue
		}
		if !p.OnSite {
			if len(p.Uses) > 0 {
				return nil, fmt.Errorf("%s n’a pas de chemin : ajoutez-lui un accès à distance ou l’accès sur place avant de l’attribuer.", p.Name)
			}
			continue
		}
		e := &agentv1.Vpn{Id: p.Id, Name: p.Name, Reach: agentv1.Reach_REACH_OFFICE_ONLY,
			AllowedIps: slices.Clone(p.AllowedIps), Dns: slices.Clone(p.Dns), DnsDomains: slices.Clone(p.DnsDomains), Uses: cloneUses(p.Uses),
			ProbeUrl: p.ProbeUrl, ProbeText: p.ProbeText, ProbeSigner: p.ProbeSigner, ProbeFingerprint: p.ProbeFingerprint,
			ProbeKey: p.ProbeKey, ProbeAddress: p.ProbeAddress}
		if err := add(e); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func cloneUses(uses []*agentv1.Use) []*agentv1.Use {
	out := make([]*agentv1.Use, len(uses))
	for i, u := range uses {
		out[i] = proto.Clone(u).(*agentv1.Use)
	}
	return out
}

// learned keeps in each private network what the engines learned of its
// page on its path: the key of its server and its address. It tells
// whether anything changed, to save.
func learned(state *agentv1.StoredState, effective []*agentv1.Vpn) bool {
	changed := false
	for _, e := range effective {
		id := e.Id
		if v := slices.IndexFunc(state.Vpns, func(v *agentv1.Vpn) bool { return v.Id == e.Id }); v >= 0 {
			id = state.Vpns[v].Place
		}
		p := placeOf(state, id)
		// Learned for the page it was asked with only.
		if p == nil || p.ProbeUrl != e.ProbeUrl {
			continue
		}
		if p.ProbeKey != e.ProbeKey || p.ProbeAddress != e.ProbeAddress {
			p.ProbeKey, p.ProbeAddress = e.ProbeKey, e.ProbeAddress
			changed = true
		}
	}
	return changed
}

// pathOf is the effective connection that carries the private network id,
// nil without path.
func pathOf(state *agentv1.StoredState, effective []*agentv1.Vpn, id string) *agentv1.Vpn {
	want := id
	if v := leading(state, id); v != nil {
		want = v.Id
	}
	for _, e := range effective {
		if e.Id == want {
			return e
		}
	}
	return nil
}

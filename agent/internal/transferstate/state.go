// Package transferstate describes the explicitly portable personal settings.
// It never accepts raw copies of the agent's protected directory or its seals.
package transferstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const MaxBytes = 512 << 10

var Names = []string{"archipelagos.pb", "file-sending.pb", "clipboard-sending.pb", "device-rules.pb", "device-access.pb", "network-state.pb", "wifi.pb", "catalog-tokens.json", GivenCatalogTokens}

// GivenCatalogTokens is the file of the tokens of the private catalogs the
// policy of the person gives her (ARCHITECTURE.md 12.9), by their address:
// kept by osixia-atoll-agent in her space, in her vault, never in the
// policy.
const GivenCatalogTokens = "given-catalog-tokens.json"

var ErrInvalid = errors.New("Les réglages personnels de cet export ne sont pas valides.")

type State map[string][]byte

func message(name string) proto.Message {
	switch name {
	case "archipelagos.pb":
		return &agentv1.Archipelagos{}
	case "file-sending.pb", "clipboard-sending.pb":
		return &agentv1.FileSending{}
	case "device-rules.pb":
		return &agentv1.DeviceRules{}
	case "device-access.pb":
		return &agentv1.DeviceAccess{}
	case "network-state.pb":
		return &agentv1.StoredState{}
	case "wifi.pb":
		return &netvmv1.Config{}
	}
	return nil
}
func Decode(name string, raw []byte) (proto.Message, error) {
	m := message(name)
	if m == nil || strict.Unmarshal(raw, m) != nil {
		return nil, ErrInvalid
	}
	return m, nil
}
func (s State) Validate() error {
	total := 0
	for name, raw := range s {
		total += len(raw)
		if total > MaxBytes || !slices.Contains(Names, name) {
			return ErrInvalid
		}
		if name == "catalog-tokens.json" {
			if _, err := tokens(raw); err != nil {
				return err
			}
			continue
		}
		if name == GivenCatalogTokens {
			if _, err := GivenTokens(raw); err != nil {
				return err
			}
			continue
		}
		if _, err := Decode(name, raw); err != nil {
			return err
		}
	}
	return nil
}
func tokens(raw []byte) (map[string]string, error) {
	var values map[string]string
	if json.Unmarshal(raw, &values) != nil || len(values) > 64 {
		return nil, ErrInvalid
	}
	for address, token := range values {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return nil, ErrInvalid
		}
		if !strings.HasPrefix(address, "https://") || len(address) > 2048 || len(token) == 0 || len(token) > 4096 || !utf8.ValidString(token) || strings.ContainsFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return nil, ErrInvalid
		}
	}
	return values, nil
}
func CatalogKey(address string) string {
	sum := sha256.Sum256([]byte(address))
	return "catalog:" + hex.EncodeToString(sum[:])
}

// GivenCatalogKey is the key of the token of the private catalog at
// address that the policy gives, apart from those the person keeps.
func GivenCatalogKey(address string) string {
	sum := sha256.Sum256([]byte(address))
	return "given-catalog:" + hex.EncodeToString(sum[:])
}

// GivenTokens reads the tokens of the private catalogs the policy gives,
// as osixia-atoll-agent keeps them (GivenCatalogTokens), strictly: each
// one that HTTP Basic carries, as many as a policy gives at most.
func GivenTokens(raw []byte) (map[string]string, error) {
	values, err := tokens(raw)
	if err != nil || len(values) > policy.MaxCatalogs {
		return nil, ErrInvalid
	}
	for _, token := range values {
		if !policy.ValidCatalogToken(token) {
			return nil, ErrInvalid
		}
	}
	return values, nil
}
func (s State) Secrets() (map[string]string, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for name, raw := range s {
		switch name {
		case "wifi.pb":
			m, _ := Decode(name, raw)
			c := m.(*netvmv1.Config)
			for _, n := range c.Connections {
				if n == nil {
					return nil, ErrInvalid
				}
				if !n.Organization && (n.Password != "" || n.Enterprise != nil) {
					out["personal-wifi:"+n.Id] = "Wi-Fi « " + string(n.Ssid) + " »"
				}
			}
			for _, wired := range c.Wired {
				if wired == nil {
					return nil, ErrInvalid
				}
				if wired.Enterprise != nil {
					out["wired:"+wired.Mac] = "Accès par câble « " + wired.Mac + " »"
				}
			}
		case "network-state.pb":
			m, _ := Decode(name, raw)
			for _, v := range m.(*agentv1.StoredState).Vpns {
				if v == nil {
					return nil, ErrInvalid
				}
				out["vpn:"+v.Id] = "Accès privé « " + v.Name + " »"
			}
		case "catalog-tokens.json":
			values, _ := tokens(raw)
			for address := range values {
				out[CatalogKey(address)] = "Catalogue « " + address + " »"
			}
		case GivenCatalogTokens:
			values, _ := tokens(raw)
			for address := range values {
				out[GivenCatalogKey(address)] = "Accès au catalogue « " + address + " »"
			}
		}
	}
	for key, label := range out {
		if len(key) > 160 || len(label) > 2200 || !utf8.ValidString(label) || strings.ContainsFunc(label, unicode.IsControl) {
			return nil, ErrInvalid
		}
	}
	return out, nil
}

// Filter removes unselected credentials and all dependent connection profiles.
// Selection is checked again here, independent of interface defaults.
func (s State) Filter(settings bool, selected []string) (State, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if !settings && len(selected) == 0 {
		return nil, nil
	}
	out := State{}
	for name, raw := range s {
		if name == "catalog-tokens.json" || name == GivenCatalogTokens {
			key := CatalogKey
			if name == GivenCatalogTokens {
				key = GivenCatalogKey
			}
			values, _ := tokens(raw)
			for address := range values {
				if !slices.Contains(selected, key(address)) {
					delete(values, address)
				}
			}
			if len(values) > 0 {
				out[name], _ = json.Marshal(values)
			}
			continue
		}
		m, _ := Decode(name, raw)
		switch c := m.(type) {
		case *netvmv1.Config:
			c.Connections = slices.DeleteFunc(c.Connections, func(n *netvmv1.Connection) bool {
				return n == nil || n.Organization || (!settings && n.Password == "" && n.Enterprise == nil) || ((n.Password != "" || n.Enterprise != nil) && !slices.Contains(selected, "personal-wifi:"+n.Id))
			})
			// Cable identifiers and addresses belong to the source hardware. Their
			// credentials are not silently attached to another physical network.
			c.Generation = 0
			c.Wired = slices.DeleteFunc(c.Wired, func(w *netvmv1.Wired) bool {
				return w == nil || w.Enterprise == nil || !slices.Contains(selected, "wired:"+w.Mac)
			})
			for _, w := range c.Wired {
				w.Address = nil
			}
			c.EthernetDisabled = nil
			c.DhcpHostname = ""
			c.PortalUrl = ""
			c.PortalAnswer = ""
			c.WeakForbidden = false
			if !settings && len(c.Connections) == 0 && len(c.Wired) == 0 {
				continue
			}
			if !settings {
				c.Proposed = nil
				c.WifiEnabled = true
			}
		case *agentv1.StoredState:
			c.Vpns = slices.DeleteFunc(c.Vpns, func(v *agentv1.Vpn) bool { return v == nil || !slices.Contains(selected, "vpn:"+v.Id) })
			needed := map[string]bool{}
			for _, v := range c.Vpns {
				needed[v.Place] = true
				v.Link = ""
				v.Failure = ""
				v.Probe = ""
				v.Idle = true
				v.Enabled = false
			}
			c.Places = slices.DeleteFunc(c.Places, func(p *agentv1.Place) bool {
				return p == nil || !needed[p.Id] && (!settings || !p.OnSite || p.Policy != "")
			})
			for _, p := range c.Places {
				p.Via = ""
				p.Link = ""
				p.Failure = ""
				p.Probe = ""
				p.Idle = true
			}
			if settings {
				reached := map[string]bool{}
				for _, p := range c.Places {
					for _, u := range p.Uses {
						if u != nil && (u.Required || u.On) {
							reached[u.Environment] = true
						}
					}
				}
				for _, v := range c.Vpns {
					for _, u := range v.Uses {
						if u != nil && (u.Required || u.On) {
							reached[u.Environment] = true
						}
					}
				}
				for _, id := range c.TunnelsOnly {
					if !reached[id] && id == "_host" {
						return nil, errors.New("Pour reprendre le réseau de cet ordinateur, sélectionnez aussi son accès privé, ou ne reprenez pas les réglages personnels.")
					}
					if !reached[id] && !slices.Contains(c.NoNetwork, id) {
						c.NoNetwork = append(c.NoNetwork, id)
						if d := c.ChosenDefaults[id]; d != nil {
							d.NetworkAllowed = false
						}
					}
				}
			}
			if !settings && len(c.Vpns) == 0 {
				continue
			}
			if !settings {
				c.LocalNetwork = nil
				c.TunnelsOnly = nil
				c.NoWifi = nil
				c.NoWired = nil
				c.CaptureAllowed = nil
				c.NoNetwork = nil
				c.ChosenDefaults = nil
			}
		default:
			if !settings {
				continue
			}
		}
		var err error
		out[name], err = proto.Marshal(m)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Remap translates only known reference fields, never arbitrary strings such
// as passwords. References without a selected destination are dropped.
func (s State) Remap(ids map[string]string) (State, bool, error) {
	if err := s.Validate(); err != nil {
		return nil, false, err
	}
	out := State{}
	omitted := false
	lookup := func(id string) string {
		next := ids[id]
		omitted = omitted || next == ""
		return next
	}
	mapID := func(id string) string {
		if id == "_host" {
			return "_host"
		}
		return lookup(id)
	}
	list := func(from []string) []string {
		var to []string
		for _, id := range from {
			if next := mapID(id); next != "" && !slices.Contains(to, next) {
				to = append(to, next)
			}
		}
		return to
	}
	uses := func(from []*agentv1.Use) []*agentv1.Use {
		var to []*agentv1.Use
		for _, u := range from {
			if u != nil {
				if next := mapID(u.Environment); next != "" {
					u.Environment = next
					to = append(to, u)
				}
			}
		}
		return to
	}
	for name, raw := range s {
		if name == "catalog-tokens.json" || name == GivenCatalogTokens {
			out[name] = slices.Clone(raw)
			continue
		}
		m, _ := Decode(name, raw)
		switch c := m.(type) {
		case *agentv1.Archipelagos:
			next := map[string]string{}
			for id, group := range c.Islets {
				if target := lookup(id); target != "" {
					next[target] = group
				}
			}
			c.Islets = next
		case *agentv1.FileSending:
			c.NoSend = list(c.NoSend)
			c.NoReceive = list(c.NoReceive)
			c.OpenUrls = list(c.OpenUrls)
			c.MakeSafe = list(c.MakeSafe)
			c.ChosenIslets = list(c.ChosenIslets)
		case *agentv1.DeviceRules:
			next := map[string]*agentv1.IsletDeviceRules{}
			for id, rules := range c.Islets {
				if target := lookup(id); target != "" {
					next[target] = rules
				}
			}
			c.Islets = next
		case *agentv1.DeviceAccess:
			next := make(map[string]bool)
			for id, on := range c.IsletSpeakers {
				if target := lookup(id); target != "" {
					next[target] = on
				}
			}
			c.IsletSpeakers = next
			c.SpeakerRelay = false
			c.UsbImposed = false
			c.CameraImposed = false
			c.MicrophoneImposed = false
			c.SpeakersImposed = false
		case *agentv1.StoredState:
			for _, v := range c.Vpns {
				v.Uses = uses(v.Uses)
			}
			for _, p := range c.Places {
				p.Uses = uses(p.Uses)
			}
			c.LocalNetwork = list(c.LocalNetwork)
			c.TunnelsOnly = list(c.TunnelsOnly)
			c.NoWired = list(c.NoWired)
			c.NoWifi = list(c.NoWifi)
			c.CaptureAllowed = list(c.CaptureAllowed)
			c.NoNetwork = list(c.NoNetwork)
			next := make(map[string]*agentv1.IsletNetworkDefaults)
			for id, d := range c.ChosenDefaults {
				if target := lookup(id); target != "" {
					next[target] = d
				}
			}
			c.ChosenDefaults = next
		}
		var err error
		out[name], err = proto.Marshal(m)
		if err != nil {
			return nil, false, err
		}
	}
	return out, omitted, nil
}

// ReidentifyNetworks gives copied profiles stable new local identifiers.
// The fresh person identity namespaces them and makes retries idempotent.
func (s State) ReidentifyNetworks(person string) (State, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	out := State{}
	for name, raw := range s {
		if name != "network-state.pb" && name != "wifi.pb" {
			out[name] = slices.Clone(raw)
			continue
		}
		id := func(kind, old string) string {
			if old == "" {
				return ""
			}
			sum := sha256.Sum256([]byte("osixia-atoll import network v1\x00" + person + "\x00" + kind + "\x00" + old))
			return hex.EncodeToString(sum[:6])
		}
		m, err := Decode(name, raw)
		if err != nil {
			return nil, err
		}
		switch v := m.(type) {
		case *netvmv1.Config:
			for _, connection := range v.Connections {
				connection.Id = id("wifi", connection.Id)
			}
		case *agentv1.StoredState:
			for _, connection := range v.Vpns {
				connection.Id = id("vpn", connection.Id)
				connection.Place = id("place", connection.Place)
			}
			for _, place := range v.Places {
				place.Id = id("place", place.Id)
				place.Via = ""
			}
		}
		out[name], err = proto.Marshal(m)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// WithoutComputerUses gives s without the uses of private networks by the
// computer itself, and whether it had any: the computer that receives it
// has its own private network (ARCHITECTURE.md 9).
func (s State) WithoutComputerUses() (State, bool, error) { return s.withoutComputerUses("", true) }

// WithoutFormerComputerUses is WithoutComputerUses for the uses of before
// the last own private network of the computer, whose mark is mark
// (vpn.Service.ComputerMark); empty, it never had any and s stays whole.
func (s State) WithoutFormerComputerUses(mark string) (State, bool, error) {
	if mark == "" {
		return s, false, nil
	}
	return s.withoutComputerUses(mark, false)
}

func (s State) withoutComputerUses(mark string, all bool) (State, bool, error) {
	raw, ok := s[networkState]
	if !ok {
		return s, false, nil
	}
	m, err := Decode(networkState, raw)
	if err != nil {
		return nil, false, err
	}
	state, ok := m.(*agentv1.StoredState)
	if !ok {
		return nil, false, ErrInvalid
	}
	if !all && state.ComputerMark == mark {
		return s, false, nil
	}
	had := false
	drop := func(uses []*agentv1.Use) []*agentv1.Use {
		n := len(uses)
		uses = slices.DeleteFunc(uses, func(u *agentv1.Use) bool { return u.GetEnvironment() == "_host" })
		had = had || len(uses) != n
		return uses
	}
	for _, v := range state.Vpns {
		v.Uses = drop(v.Uses)
	}
	for _, p := range state.Places {
		p.Uses = drop(p.Uses)
	}
	if !had {
		return s, false, nil
	}
	out := maps.Clone(s)
	out[networkState], err = proto.Marshal(state)
	return out, true, err
}

const networkState = "network-state.pb"

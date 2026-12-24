package desktop

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The Wi-Fi networks and the cable of the organisation (contracts/policy
// wifi.go), set by the administrator in the page Réseau: osixia-atoll-agent keeps
// them, checks them and gives them to the network VM; the interface never
// reads the password of a network back, only sends a new one.

// OrgWiFiView is a Wi-Fi of the organisation, for the page, without its
// password.
type OrgWiFiView struct {
	ID       string `json:"id"`
	Imposed  bool   `json:"imposed"`
	Key      string `json:"key"`
	SSID     string `json:"ssid"`
	Hidden   bool   `json:"hidden"`
	Security string `json:"security"`
	Method   string `json:"method,omitempty"`
	Domain   string `json:"domain,omitempty"`
	// Authority is the private one of its server, nil for those the system
	// knows.
	Authority *AuthorityView `json:"authority,omitempty"`
}

// AuthorityView is the private authority of the server of an enterprise
// network: its name, and until when its certificate holds, in Unix seconds.
type AuthorityView struct {
	Name  string `json:"name"`
	Until int64  `json:"until"`
}

func authorityView(e policy.EnterpriseAuth) *AuthorityView {
	c, err := policy.CheckAuthority(e.Authority())
	if err != nil {
		return nil
	}
	name := c.Subject.CommonName
	if name == "" && len(c.Subject.Organization) > 0 {
		name = c.Subject.Organization[0]
	}
	return &AuthorityView{Name: name, Until: c.NotAfter.Unix()}
}

// CableAccountView is how the cables of the organisation sign in.
type CableAccountView struct {
	Imposed   bool           `json:"imposed"`
	Method    string         `json:"method"`
	Domain    string         `json:"domain"`
	Authority *AuthorityView `json:"authority,omitempty"`
}

// ServerInput is the server of an enterprise network as the administrator
// gives it. OwnAuthority: its certificate comes from a private authority,
// read from Certificate on a key, or the one the policy has without a file.
type ServerInput struct {
	Method       string   `json:"method"`
	Domain       string   `json:"domain"`
	OwnAuthority bool     `json:"ownAuthority"`
	Certificate  *USBFile `json:"certificate"`
}

// CableAccountInput is how the cables sign in, as the administrator gives it.
type CableAccountInput struct {
	Imposed bool `json:"imposed"`
	ServerInput
}

// authority reads the certificate the administrator chose, before the
// policy changes; empty without one.
func (a *App) authority(s ServerInput) (string, error) {
	if !s.OwnAuthority || s.Certificate == nil {
		return "", nil
	}
	if a.Agent == nil {
		return "", errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), usbFilesWithin)
	defer cancel()
	return a.Agent.USBAuthority(ctx, agentclient.USBFile{BusID: s.Certificate.BusID, Path: s.Certificate.Path})
}

// server is s for the policy, its authority ca just read, or that of
// former: never the authorities of the system instead of the one asked.
func (s ServerInput) server(ca string, former *policy.EnterpriseAuth) (*policy.EnterpriseAuth, error) {
	e := &policy.EnterpriseAuth{Method: s.Method, Domain: strings.TrimSpace(s.Domain)}
	if !s.OwnAuthority {
		return e, nil
	}
	if e.CA = ca; ca == "" && former != nil {
		e.CA = former.CA
	}
	if e.CA == "" {
		return nil, errors.New("Choisissez le certificat de l’organisation, sur une clé USB.")
	}
	return e, nil
}

// OrgNetworks are the networks of the organisation the policy gives.
type OrgNetworks struct {
	WiFis []OrgWiFiView     `json:"wifis"`
	Cable *CableAccountView `json:"cable"`
}

func (a *App) orgNetworks() OrgNetworks {
	p := a.policy()
	r := OrgNetworks{WiFis: []OrgWiFiView{}}
	given := p.OrgWiFisNow()
	for _, key := range slices.Sorted(maps.Keys(given)) {
		s := given[key]
		v := OrgWiFiView{ID: hex.EncodeToString([]byte(s.Value.SSID)), Imposed: s.Imposed, Key: key, SSID: s.Value.SSID, Hidden: s.Value.Hidden, Security: s.Value.Security}
		if e := s.Value.Enterprise; e != nil {
			v.Method, v.Domain, v.Authority = e.Method, e.Domain, authorityView(*e)
		}
		r.WiFis = append(r.WiFis, v)
	}
	if c := p.CableAccountNow(); c != nil {
		r.Cable = &CableAccountView{Imposed: c.Imposed, Method: c.Value.Method, Domain: c.Value.Domain, Authority: authorityView(c.Value)}
	}
	return r
}

// OrgWiFiInput is a Wi-Fi of the organisation as the administrator gives
// it; an empty password on a personal network keeps the one osixia-atoll-agent has.
type OrgWiFiInput struct {
	Imposed  bool   `json:"imposed"`
	SSID     string `json:"ssid"`
	Hidden   bool   `json:"hidden"`
	Security string `json:"security"`
	Password string `json:"password"`
	ServerInput
}

var errNoAgent = errors.New("Le service Osixia Atoll ne répond pas.")

// SetOrgWiFi changes the Wi-Fi of the organisation key, in the
// administrator mode, from the network itself (« Modifier pour la
// politique… »); it returns its key.
func (p *API) SetOrgWiFi(key string, w OrgWiFiInput) (string, error) {
	var ca string
	if w.Security == policy.WiFiEnterprise {
		var err error
		if ca, err = p.app.authority(w.ServerInput); err != nil {
			return key, err
		}
	}
	err := p.app.editPolicy(func(c *policy.Policy) error {
		w.SSID = strings.TrimSpace(w.SSID)
		v := policy.OrgWiFi{SSID: w.SSID, Hidden: w.Hidden, Security: w.Security}
		switch w.Security {
		case policy.WiFiPersonal:
			v.Password = w.Password
		case policy.WiFiEnterprise:
			var err error
			if v.Enterprise, err = w.server(ca, c.WiFiNetworks[key].Value.Enterprise); err != nil {
				return err
			}
		}
		if key == "" {
			key = policy.NewWiFiKey(w.SSID, c.WiFiNetworks)
		} else if _, ok := c.WiFiNetworks[key]; !ok {
			return errors.New("Ce Wi-Fi n’est plus dans la politique.")
		}
		if c.WiFiNetworks == nil {
			c.WiFiNetworks = map[string]policy.Setting[policy.OrgWiFi]{}
		}
		c.WiFiNetworks[key] = policy.Setting[policy.OrgWiFi]{Value: v, Imposed: w.Imposed}
		return nil
	})
	return key, err
}

// SetCableAccount changes how the cables of the organisation sign in, in
// the administrator mode, from the port (its « Modifier »).
func (p *API) SetCableAccount(account *CableAccountInput) error {
	var ca string
	if account != nil {
		var err error
		if ca, err = p.app.authority(account.ServerInput); err != nil {
			return err
		}
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		if account == nil {
			c.CableAccount = nil
			return nil
		}
		var former *policy.EnterpriseAuth
		if c.CableAccount != nil {
			former = &c.CableAccount.Value
		}
		server, err := account.server(ca, former)
		if err != nil {
			return err
		}
		c.CableAccount = &policy.Setting[policy.EnterpriseAuth]{Value: *server, Imposed: account.Imposed}
		return nil
	})
}

// AdoptWiFi adds the saved Wi-Fi network id (its name in hexadecimal) to
// the policy, imposed, as it is: osixia-atoll-agent copies it,
// password included, from its own store. ReleaseWiFi takes it out, this
// computer keeping it with its password.
func (p *API) AdoptWiFi(id string) error   { return p.app.wifiPolicy(id, true) }
func (p *API) ReleaseWiFi(id string) error { return p.app.wifiPolicy(id, false) }

func (a *App) wifiPolicy(id string, in bool) error {
	ssid, err := hex.DecodeString(id)
	if err != nil || len(ssid) == 0 {
		return errors.New("Réseau inconnu.")
	}
	return a.networkPolicy(ssid, "", "", in)
}

// AdoptCable adds how the port name (its MAC address) signs in to the
// policy: the method and the domain, never the account.
// ReleaseCable takes it out, each port then signing in as it was set.
func (p *API) AdoptCable(name string) error   { return p.app.networkPolicy(nil, name, "", true) }
func (p *API) ReleaseCable(name string) error { return p.app.networkPolicy(nil, name, "", false) }

// AdoptPrivateNetwork makes the private network place, created on this
// computer, that of the policy: its key, its addresses, the account of the
// person and its uses here kept; the other computers enrol.
// ReleasePrivateNetwork gives it back to this computer, all kept.
func (p *API) AdoptPrivateNetwork(place string) error {
	return p.app.networkPolicy(nil, "", place, true)
}
func (p *API) ReleasePrivateNetwork(place string) error {
	return p.app.networkPolicy(nil, "", place, false)
}

func (a *App) networkPolicy(ssid []byte, mac, place string, in bool) error {
	return a.editPolicyBy(func(ctx context.Context) error {
		if in {
			return a.Agent.AdoptNetwork(ctx, ssid, mac, place)
		}
		return a.Agent.ReleaseNetwork(ctx, ssid, mac, place)
	})
}

// editPolicy changes the policy through
// osixia-atoll-agent, which accepts it in the administrator mode only and checks
// it, then reads the policy that applies again.
func (a *App) editPolicy(edit func(*policy.Policy) error) error {
	return a.editPolicyWith(edit, (*agentclient.Client).SetPolicy)
}

// editPolicyErasing is editPolicy, the administrator having confirmed that
// the islets it no longer imposes are erased (withdrawn.go).
func (a *App) editPolicyErasing(edit func(*policy.Policy) error) error {
	return a.editPolicyWith(edit, (*agentclient.Client).SetPolicyErasing)
}

func (a *App) editPolicyWith(edit func(*policy.Policy) error, set func(*agentclient.Client, context.Context, policy.Policy) error) error {
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	current, err := a.Agent.ReadPolicy(ctx)
	if err != nil {
		return err
	}
	if err := edit(&current); err != nil {
		return err
	}
	return a.editPolicyBy(func(ctx context.Context) error {
		return set(a.Agent, ctx, current)
	})
}

// editPolicyBy asks osixia-atoll-agent for a change of the policy or of the
// configuration of the computer, then reads both again.
func (a *App) editPolicyBy(change func(ctx context.Context) error) error {
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := change(ctx); err != nil {
		return err
	}
	a.readDocumentsAgain(ctx)
	a.publishAll()
	return nil
}

// editComputer changes the configuration of the computer through
// osixia-atoll-agent, as editPolicy the policy.
func (a *App) editComputer(edit func(*policy.Computer) error) error {
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := a.Agent.ReadDocuments(ctx)
	if err != nil {
		return err
	}
	if err := edit(&d.Computer); err != nil {
		return err
	}
	return a.editPolicyBy(func(ctx context.Context) error {
		return a.Agent.SetComputer(ctx, d.Computer)
	})
}

// editOrganization changes the configuration of the organisation through
// osixia-atoll-agent, as editPolicy the policy.
func (a *App) editOrganization(edit func(*policy.Organization) error) error {
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := a.Agent.ReadDocuments(ctx)
	if err != nil {
		return err
	}
	if err := edit(&d.Organization); err != nil {
		return err
	}
	return a.editPolicyBy(func(ctx context.Context) error {
		return a.Agent.SetOrganization(ctx, d.Organization)
	})
}

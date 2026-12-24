package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// withPolicy adds the policies to the local API, call (ARCHITECTURE.md 8):
// ACTION_POLICY reads that of person, the only one, and the configuration
// of the computer and of its organisation; ACTION_SET_POLICY,
// ACTION_SET_COMPUTER and ACTION_SET_ORGANIZATION replace them,
// reserved to the administrator mode (withAdmin); every response carries
// the revision of both; changed follows a change, for what they bound to
// apply it at once.
func withPolicy(call func(context.Context, *agentv1.Request) *agentv1.Response, store *policystore.Store, personOf func() string, network func() *netvm.Manager, vpns policyVPNs, adminOpen func() bool, changed func()) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		person := personOf()
		var response *agentv1.Response
		// A private network of the policy saved in the administrator mode:
		// changed in the policy, under the same key.
		if place := savedPlace(r); place != "" && vpns != nil && adminOpen != nil && adminOpen() && vpns.GivenKey(place) != "" {
			response, done := editGivenVPN(ctx, call, store, person, vpns, place, r)
			if done && changed != nil {
				changed()
			}
			response.PolicyRevision = store.Revision(person)
			return response
		}
		switch r.Action {
		case agentv1.Action_ACTION_POLICY:
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			// The passwords of the Wi-Fi of the organisation stay here; what
			// the MDM locks is shown (Locked), for the interface to say who
			// set it.
			effective := store.ShownPolicy(person)
			response.IsletsProvided = len(effective.RequiredIslets()) > 0 || len(effective.InitialIslets()) > 0
			var err error
			response.Policy, err = json.Marshal(effective.WithoutSecrets())
			if err == nil {
				response.Computer, err = json.Marshal(store.ShownComputer())
			}
			if err == nil {
				response.Organization, err = json.Marshal(store.ShownOrganization())
			}
			response.OrganizationView = organizationView(store.Managed() || mdmBegun(offlineEnrollment.Load()))
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_SET_ORGANIZATION:
			done, err := setOrganization(store, r)
			if done && changed != nil {
				changed()
			}
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_SET_TIME_SERVERS:
			done, err := store.SetTimeServers(policy.TimeServers{Names: r.TimeServers, Authority: r.TimeAuthority})
			if done {
				log.Printf("policy-computer-changed%s", imputed())
				if changed != nil {
					changed()
				}
			}
			response = &agentv1.Response{}
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_SET_COMPUTER:
			done, err := setComputer(store, r)
			if done && changed != nil {
				changed()
			}
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_SET_POLICY:
			done, err := setPolicy(store, person, r)
			if done && changed != nil {
				changed()
			}
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_RELEASE_NETWORK:
			done, err := releaseNetwork(store, person, network, vpns, r)
			if done && changed != nil {
				changed()
			}
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_ADOPT_NETWORK:
			done, err := adoptNetwork(store, person, network, vpns, r)
			if done && changed != nil {
				changed()
			}
			response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_PUT_POLICY_FILE:
			_, err := store.PutFile(r.PolicyFile, r.PolicyFileOffset, r.PolicyFileSize, r.PolicyFileData)
			response = &agentv1.Response{}
			if err != nil {
				response.Error = err.Error()
			}
		case agentv1.Action_ACTION_POLICY_FILE:
			// The part alone: with the whole state, it would not fit.
			part, size, err := store.ReadFile(person, r.PolicyFile, r.PolicyFileOffset)
			response = &agentv1.Response{PolicyFileData: part, PolicyFileSize: size}
			if err != nil {
				response.Error = err.Error()
			}
		default:
			response = call(ctx, r)
		}
		response.PolicyRevision = store.Revision(person)
		return response
	}
}

func setPolicy(store *policystore.Store, person string, r *agentv1.Request) (bool, error) {
	p := policy.Policy{}
	if len(r.Policy) > 0 {
		// The interface sends back what it read, without the passwords it
		// never had: those of the policy kept stay.
		former, err := store.Get(person)
		if err != nil {
			return false, err
		}
		if p, err = policy.ParseKeeping(r.Policy, former); err != nil {
			return false, err
		}
		if err = p.CheckNewAuthorities(former, time.Now()); err != nil {
			return false, err
		}
	}
	set := store.Set
	if r.ConfirmIsletWithdrawal {
		set = store.SetConfirmed
	}
	changed, err := set(person, p)
	if changed {
		log.Printf("policy-person-changed for=%s%s", person, imputed())
	}
	return changed, err
}

func setComputer(store *policystore.Store, r *agentv1.Request) (bool, error) {
	c := policy.Computer{}
	if len(r.Computer) > 0 {
		var err error
		if c, err = policy.ParseComputer(r.Computer); err != nil {
			return false, err
		}
	}
	// On our ISO, the administrator never forbids a module Atoll needs,
	// named or a driver of the hardware cut (blocked_modules.go).
	if err := refuseNeededModules(c.ForbiddenModules(), store.ShownComputer().ForbiddenModules()); err != nil {
		return false, err
	}
	changed, err := store.SetComputer(c)
	if changed {
		log.Printf("policy-computer-changed%s", imputed())
	}
	return changed, err
}

func setOrganization(store *policystore.Store, r *agentv1.Request) (bool, error) {
	o := policy.Organization{}
	if len(r.Organization) > 0 {
		var err error
		if o, err = policy.ParseOrganization(r.Organization); err != nil {
			return false, err
		}
	}
	changed, err := store.SetOrganization(o)
	if changed {
		log.Printf("policy-organization-changed%s", imputed())
	}
	return changed, err
}

// policyVPNs are the private networks of this computer (vpn.Service), which
// go into the policy and come back from it.
type policyVPNs interface {
	Adopt(place string, write func(policy.OrgVPN) (string, error)) error
	Release(place string, write func(key string) error) error
	GivenKey(place string) string
}

// savedPlace is the private network a save of the interface changes, empty
// for another request.
func savedPlace(r *agentv1.Request) string {
	switch r.Action {
	case agentv1.Action_ACTION_SAVE_PLACE:
		return r.Place.GetId()
	case agentv1.Action_ACTION_SAVE:
		if id := r.Place.GetId(); id != "" {
			return id
		}
		return r.Vpn.GetPlace()
	}
	return ""
}

// editGivenVPN saves a private network of the policy as the administrator
// changed it: given back to this computer, saved as one of its own, then
// into the policy again under the same key, the computers already enrolled
// seeing it changed only. A save refused puts it back as it was in the
// policy; one the policy no longer takes stays this computer's, said.
func editGivenVPN(ctx context.Context, call func(context.Context, *agentv1.Request) *agentv1.Response, store *policystore.Store, person string, vpns policyVPNs, place string, r *agentv1.Request) (*agentv1.Response, bool) {
	key := vpns.GivenKey(place)
	former, err := store.Get(person)
	if err == nil {
		err = lockedForAll(store, person, "vpns")
	}
	if err != nil {
		response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		response.Error = err.Error()
		return response, false
	}
	if err := vpns.Release(place, func(key string) error { return removeVPN(store, person, key) }); err != nil {
		response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		response.Error = err.Error()
		return response, false
	}
	response := call(ctx, r)
	if err := adoptVPN(store, person, vpns, place, key); err != nil {
		if response.Error == "" {
			response.Error = "Modifié, mais il n’a pas pu revenir dans la politique : " + err.Error()
		} else if _, setErr := store.Set(person, former); setErr == nil {
			// Back as it was: the policy, then the mark, by a new adoption.
			_ = adoptVPN(store, person, vpns, place, key)
		}
	}
	log.Printf("policy: computer changed, a private network of the policy saved")
	return response, true
}

// removeVPN removes the private network key from the policy of the
// computer.
func removeVPN(store *policystore.Store, person, key string) error {
	p, err := store.Get(person)
	if err != nil {
		return err
	}
	p.VPNs = maps.Clone(p.VPNs)
	delete(p.VPNs, key)
	if len(p.VPNs) == 0 {
		p.VPNs = nil
	}
	_, err = store.Set(person, p)
	return err
}

// adoptVPN makes the private network place that of the policy, under key
// when given and free, else a new one from its name: the policy written
// first, the network then marked, both under the lock of the private
// networks.
func adoptVPN(store *policystore.Store, person string, vpns policyVPNs, place, key string) error {
	return vpns.Adopt(place, func(o policy.OrgVPN) (string, error) {
		p, err := store.Get(person)
		if err != nil {
			return "", err
		}
		k := key
		if _, taken := p.VPNs[k]; k == "" || taken {
			k = policy.NewVPNKey(o.Name, p.VPNs)
		}
		p.VPNs = maps.Clone(p.VPNs)
		if p.VPNs == nil {
			p.VPNs = map[string]policy.OrgVPN{}
		}
		p.VPNs[k] = o
		_, err = store.Set(person, p)
		return k, err
	})
}

// lockedForAll refuses a change of the setting key of the policy of
// person that its MDM locks for everyone, before any side effect of the
// change (ARCHITECTURE.md 8.2).
func lockedForAll(store *policystore.Store, person, key string) error {
	if store.ShownPolicy(person).Locked[key] == policy.LockAll {
		return policy.ErrLockedByOrganization
	}
	return nil
}

func networkPolicyKey(r *agentv1.Request) string {
	key := "wifiNetworks"
	switch {
	case r.Place.GetId() != "":
		key = "vpns"
	case len(r.Wifi.GetSsid()) == 0 && r.Id != "":
		key = "cableAccount"
	}
	return key
}

// releaseNetwork removes from the policy the network of r,
// which stays this computer's (ACTION_RELEASE_NETWORK): a Wi-Fi with its
// password, the cable as each port signs in, a private network with its
// key, its addresses, its account and its uses.
func releaseNetwork(store *policystore.Store, person string, network func() *netvm.Manager, vpns policyVPNs, r *agentv1.Request) (bool, error) {
	// Refused before anything is given back to this computer.
	if err := lockedForAll(store, person, networkPolicyKey(r)); err != nil {
		return false, err
	}
	if place := r.Place.GetId(); place != "" {
		if vpns == nil {
			return false, errors.New("Réseau privé inconnu.")
		}
		if err := vpns.Release(place, func(key string) error { return removeVPN(store, person, key) }); err != nil {
			return false, err
		}
		log.Printf("policy: computer changed, a private network given back to this computer")
		return true, nil
	}
	p, err := store.Get(person)
	if err != nil {
		return false, err
	}
	switch {
	case len(r.Wifi.GetSsid()) > 0:
		key := ""
		for k, s := range p.WiFiNetworks {
			if s.Value.SSID == string(r.Wifi.Ssid) {
				key = k
			}
		}
		if key == "" {
			return false, errors.New("Ce Wi-Fi n’est pas dans la politique.")
		}
		// Kept as this computer's first, its password with it: the policy
		// written after can no longer make it forget it.
		if network != nil {
			if n := network(); n != nil {
				if err := n.ReleaseOrgWiFi(r.Wifi.Ssid); err != nil && !errors.Is(err, netvm.ErrNotSaved()) {
					return false, err
				}
			}
		}
		p.WiFiNetworks = maps.Clone(p.WiFiNetworks)
		delete(p.WiFiNetworks, key)
		if len(p.WiFiNetworks) == 0 {
			p.WiFiNetworks = nil
		}
	case r.Id != "":
		if p.CableAccount == nil {
			return false, errors.New("Le câble n’est pas dans la politique.")
		}
		p.CableAccount = nil
	default:
		return false, errors.New("Réseau inconnu.")
	}
	changed, err := store.Set(person, p)
	if changed {
		log.Printf("policy: computer changed, a network given back to this computer")
	}
	return changed, err
}

// adoptNetwork adds to the policy the network of r as this
// computer has it (ACTION_ADOPT_NETWORK), always imposed: a saved Wi-Fi
// network, its password copied from the store of the network VM, under its
// key if the policy has it already; how an Ethernet card signs in; or a
// private network.
func adoptNetwork(store *policystore.Store, person string, network func() *netvm.Manager, vpns policyVPNs, r *agentv1.Request) (bool, error) {
	if err := lockedForAll(store, person, networkPolicyKey(r)); err != nil {
		return false, err
	}
	if place := r.Place.GetId(); place != "" {
		if vpns == nil {
			return false, errors.New("Réseau privé inconnu.")
		}
		if err := adoptVPN(store, person, vpns, place, ""); err != nil {
			return false, err
		}
		log.Printf("policy: computer changed, a private network of this computer added")
		return true, nil
	}
	var n *netvm.Manager
	if network != nil {
		n = network()
	}
	if n == nil {
		return false, errors.New("Les cartes réseau ne sont pas isolées sur cet ordinateur.")
	}
	p, err := store.Get(person)
	if err != nil {
		return false, err
	}
	switch {
	case len(r.Wifi.GetSsid()) > 0:
		w, err := n.SavedOrgWiFi(r.Wifi.Ssid)
		if err != nil {
			return false, err
		}
		key := ""
		for k, s := range p.WiFiNetworks {
			if s.Value.SSID == w.SSID {
				key = k
			}
		}
		if key == "" {
			key = policy.NewWiFiKey(w.SSID, p.WiFiNetworks)
		}
		p.WiFiNetworks = maps.Clone(p.WiFiNetworks)
		if p.WiFiNetworks == nil {
			p.WiFiNetworks = map[string]policy.Setting[policy.OrgWiFi]{}
		}
		p.WiFiNetworks[key] = policy.Setting[policy.OrgWiFi]{Value: w, Imposed: true}
	case r.Id != "":
		a, err := n.CardAuth(r.Id)
		if err != nil {
			return false, err
		}
		p.CableAccount = &policy.Setting[policy.EnterpriseAuth]{Value: a, Imposed: true}
	default:
		return false, errors.New("Réseau inconnu.")
	}
	changed, err := store.Set(person, p)
	if changed {
		log.Printf("policy: computer changed, a network of this computer added")
	}
	return changed, err
}

// organizationView is what the organisation sees of this computer, for
// « À propos » (ARCHITECTURE.md 7.3): nothing without an MDM, whether the
// computer has one (managed) or an organization file names one.
func organizationView(managed bool) agentv1.OrganizationView {
	if !managed {
		return agentv1.OrganizationView_ORGANIZATION_VIEW_UNSPECIFIED
	}
	return agentv1.OrganizationView_ORGANIZATION_VIEW_STANDARD
}

// mdmBegun tells whether an enrollment with the MDM an organization file
// names is begun, its response not applied yet.
func mdmBegun(o *enrollment.Offline) bool {
	return o != nil && o.Phase() != enrollment.PhaseNone
}

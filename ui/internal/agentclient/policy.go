package agentclient

import (
	"context"
	"encoding/json"
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// Documents are what osixia-atoll-agent gives to read (ARCHITECTURE.md 8.1): the
// policy of the person open, the configuration of the computer and that of
// its organisation.
type Documents struct {
	Policy       policy.Policy
	Computer     policy.Computer
	Organization policy.Organization
	// OrganizationSees is what the MDM of the organisation sees of this
	// computer, for « À propos » (ARCHITECTURE.md 7.3): "" without an MDM,
	// "state" with one.
	OrganizationSees string
}

// Policy is the policy that applies, as osixia-atoll-agent gave it, and whether it
// gave one yet (ARCHITECTURE.md 8): osixia-atoll-agent keeps the policies, the
// interface only reads them and asks for a change.
func (c *Client) Policy() (policy.Policy, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.documents.Policy, c.policyKnown
}

// Documents are those osixia-atoll-agent gave last, and whether it gave them yet.
func (c *Client) Documents() (Documents, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.documents, c.policyKnown
}

// followPolicy reads the documents again when osixia-atoll-agent says one changed,
// with the revision in every response; it reports whether it did.
func (c *Client) followPolicy(ctx context.Context) bool {
	c.mu.Lock()
	revision, read := c.policyRevision, c.policyRead
	c.mu.Unlock()
	if revision == "" || revision == read {
		return false
	}
	d, err := c.ReadDocuments(ctx)
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.documents, c.policyKnown, c.policyRead = d, true, revision
	return true
}

// ReadPolicy reads the policy of the person open, the only one.
func (c *Client) ReadPolicy(ctx context.Context) (policy.Policy, error) {
	d, err := c.ReadDocuments(ctx)
	return d.Policy, err
}

// ReadDocuments reads the documents; read strictly again, as anything that
// comes from another process.
func (c *Client) ReadDocuments(ctx context.Context) (Documents, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
	if err != nil {
		return Documents{}, err
	}
	if len(response.Policy) == 0 || len(response.Computer) == 0 || len(response.Organization) == 0 {
		return Documents{}, errors.New("Le service Osixia Atoll n’a pas donné la politique.")
	}
	var d Documents
	if d.Policy, err = policy.ParseShown(response.Policy); err != nil {
		return Documents{}, err
	}
	if d.Computer, err = policy.ParseComputer(response.Computer); err != nil {
		return Documents{}, err
	}
	if d.Organization, err = policy.ParseOrganization(response.Organization); err != nil {
		return Documents{}, err
	}
	d.OrganizationSees = organizationSees[response.OrganizationView]
	return d, nil
}

// SetComputer asks osixia-atoll-agent to replace the configuration of the computer
// by p, empty to remove it; osixia-atoll-agent checks the administrator mode.
func (c *Client) SetComputer(ctx context.Context, p policy.Computer) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: data})
}

// SetOrganization does so for the configuration of the organisation.
func (c *Client) SetOrganization(ctx context.Context, o policy.Organization) error {
	data, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: data})
}

// SetPolicy asks osixia-atoll-agent to replace the policy of the person open by p,
// empty to remove it; osixia-atoll-agent checks the administrator mode.
func (c *Client) SetPolicy(ctx context.Context, p policy.Policy) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: data})
}

// AdoptNetwork adds to the policy, imposed, a network as it
// has it: the saved Wi-Fi network ssid, how the Ethernet card mac signs in,
// or the private network place; osixia-atoll-agent copies it from its own store.
// ReleaseNetwork takes it out, this computer keeping it as its own.
func (c *Client) AdoptNetwork(ctx context.Context, ssid []byte, mac, place string) error {
	return c.call(ctx, networkRequest(agentv1.Action_ACTION_ADOPT_NETWORK, ssid, mac, place))
}

func (c *Client) ReleaseNetwork(ctx context.Context, ssid []byte, mac, place string) error {
	return c.call(ctx, networkRequest(agentv1.Action_ACTION_RELEASE_NETWORK, ssid, mac, place))
}

func networkRequest(action agentv1.Action, ssid []byte, mac, place string) *agentv1.Request {
	r := &agentv1.Request{Action: action, Id: mac}
	if len(ssid) > 0 {
		r.Wifi = &agentv1.WifiLogin{Ssid: ssid}
	}
	if place != "" {
		r.Place = &agentv1.Place{Id: place}
	}
	return r
}

// ChangeVaultSecret asks osixia-atoll-agent to replace the secret of the open vault
// of the person by secret, the code of their security key with useKey,
// once current is checked; neither is kept here.
func (c *Client) ChangeVaultSecret(ctx context.Context, current, secret string, useKey bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_VAULT_SECRET, VaultCurrentSecret: current, VaultSecret: secret, VaultUseKey: useKey})
}

// AuthorizeVaultChange checks the current access and returns a single-use ticket.
func (c *Client) AuthorizeVaultChange(ctx context.Context, current string) (string, error) {
	r, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_AUTHORIZE_VAULT_CHANGE, VaultCurrentSecret: current})
	if err != nil {
		return "", err
	}
	if len(r.VaultChangeTicket) != 64 {
		return "", errors.New("La vérification de votre accès n’est pas disponible. Relancez Osixia Atoll après sa mise à jour.")
	}
	return r.VaultChangeTicket, nil
}
func (c *Client) FinishVaultChange(ctx context.Context, ticket, secret string, useKey bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_VAULT_SECRET, VaultChangeTicket: ticket, VaultSecret: secret, VaultUseKey: useKey})
}
func (c *Client) CancelVaultChange(ctx context.Context, ticket string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_VAULT_CHANGE, VaultChangeTicket: ticket})
}

// organizationSees names the views of agentv1.OrganizationView; one
// unknown is none.
var organizationSees = map[agentv1.OrganizationView]string{
	agentv1.OrganizationView_ORGANIZATION_VIEW_STANDARD: "state",
}

// SetTimeServers changes only the unlocked list, even outside administrator mode.
func (c *Client) SetTimeServers(ctx context.Context, t policy.TimeServers) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TIME_SERVERS, TimeServers: t.Names, TimeAuthority: t.Authority})
}

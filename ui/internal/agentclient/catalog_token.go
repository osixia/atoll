package agentclient

import (
	"context"
	"errors"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// CatalogToken asks osixia-atoll-agent for the token of the private catalog
// at address that the policy of the person gives her (ARCHITECTURE.md
// 12.9), for this reading alone: never kept by the interface. Its response
// carries nothing else to publish.
func (c *Client) CatalogToken(ctx context.Context, address string) (string, error) {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	r, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CATALOG_TOKEN, Catalog: &agentv1.TrustedCatalog{Url: address}})
	if err != nil {
		return "", err
	}
	if r.Error != "" {
		return "", errors.New(r.Error)
	}
	if !policy.ValidCatalogToken(r.CatalogToken) {
		return "", errors.New("jeton d’accès illisible")
	}
	return r.CatalogToken, nil
}

// SetCatalogToken gives osixia-atoll-agent token as the access of the person
// open to the private catalog at address her policy gives (ARCHITECTURE.md
// 12.9), kept in her space; empty, takes it away. Reserved to the
// administrator mode.
func (c *Client) SetCatalogToken(ctx context.Context, address, token string) error {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	r, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_CATALOG_TOKEN, Catalog: &agentv1.TrustedCatalog{Url: address}, CatalogToken: token})
	if err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	return nil
}

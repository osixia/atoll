package agentclient

import (
	"context"
	"errors"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"strings"
)

var errGuestUpdate = errors.New("Le service Atoll doit être mis à jour.")

// PrepareGuestUpdate also gives the version of the service the islet runs,
// when it is the signed package of this computer; empty otherwise.
func (c *Client) PrepareGuestUpdate(ctx context.Context, id string, cap *updatev1.Capability) (*agentv1.GuestUpdate, string, error) {
	r := &agentv1.GuestUpdate{Destination: id, Capability: cap}
	res, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_GUEST_UPDATE, GuestUpdate: r})
	if err != nil {
		return nil, "", err
	}
	if len(res.GuestUpdateTicket) == 0 {
		return nil, guestVersion(res.GuestUpdateVersion), nil
	}
	if len(res.GuestUpdateTicket) != 32 {
		return nil, "", errGuestUpdate
	}
	r.Ticket = res.GuestUpdateTicket
	return r, "", nil
}

// guestVersion keeps a short printable version, as signed packages have.
func guestVersion(s string) string {
	if len(s) > 96 || strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return ""
	}
	return s
}
func (c *Client) RunGuestUpdate(ctx context.Context, r *agentv1.GuestUpdate) error {
	_, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RUN_GUEST_UPDATE, GuestUpdate: r})
	return err
}
func (c *Client) DropGuestUpdate(ctx context.Context, r *agentv1.GuestUpdate) error {
	_, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DROP_GUEST_UPDATE, GuestUpdate: r})
	return err
}

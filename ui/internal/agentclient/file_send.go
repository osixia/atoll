package agentclient

import (
	"context"
	"errors"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// errFileSendsUnavailable: the agent does not know the sends between islets.
var errFileSendsUnavailable = errors.New("L’envoi de fichiers nécessite la mise à jour du service Osixia Atoll.")

// FileSending returns the rules of the computer for the sends between
// islets, nil while the agent is unavailable or does not know them.
func (c *Client) FileSending() *agentv1.FileSending {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fileSending == nil {
		return nil
	}
	return proto.Clone(c.fileSending).(*agentv1.FileSending)
}

// FileSends returns the sends between islets running, and those ended since
// a short while.
func (c *Client) FileSends() []*agentv1.FileSendState {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*agentv1.FileSendState, len(c.fileSends))
	for i, s := range c.fileSends {
		out[i] = proto.Clone(s).(*agentv1.FileSendState)
	}
	return out
}

// sending reports a send running; called with c.mu held.
func (c *Client) sending() bool {
	return slices.ContainsFunc(c.fileSends, func(s *agentv1.FileSendState) bool {
		return s.Outcome == agentv1.FileSendState_OUTCOME_UNSPECIFIED
	})
}

// SetFileSending changes the rules of the computer for the sends.
func (c *Client) SetFileSending(ctx context.Context, rules *agentv1.FileSending) error {
	if c.FileSending() == nil {
		return errFileSendsUnavailable
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_FILE_SENDING, FileSending: rules})
}

// SendFiles asks the agent to send an offer the person accepted.
func (c *Client) SendFiles(ctx context.Context, send *agentv1.FileSend) error {
	if c.FileSending() == nil {
		return errFileSendsUnavailable
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SEND_FILES, FileSend: send})
}

// CancelSend stops the running send of an offer of source.
func (c *Client) CancelSend(ctx context.Context, source string, offer uint32) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_SEND, FileSend: &agentv1.FileSend{Source: source, OfferId: offer}})
}

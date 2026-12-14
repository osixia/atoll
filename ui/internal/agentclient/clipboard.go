package agentclient

import (
	"context"
	"errors"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

func (c *Client) ClipboardSending() *agentv1.FileSending {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.clipboardSending == nil {
		return nil
	}
	return proto.Clone(c.clipboardSending).(*agentv1.FileSending)
}
func (c *Client) SetClipboardSending(ctx context.Context, r *agentv1.FileSending) error {
	if c.ClipboardSending() == nil {
		return errors.New("L’envoi de texte nécessite une mise à jour du service Atoll.")
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_CLIPBOARD_SENDING, ClipboardSending: r})
}
func (c *Client) PrepareClipboard(ctx context.Context, src, dst string) (*agentv1.ClipboardSend, error) {
	return c.prepareClipboard(ctx, src, dst, false)
}
func (c *Client) PrepareClipboardURL(ctx context.Context, src, dst string) (*agentv1.ClipboardSend, error) {
	return c.prepareClipboard(ctx, src, dst, true)
}
func (c *Client) InspectClipboardURL(ctx context.Context, src string) (bool, error) {
	res, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_INSPECT_CLIPBOARD_URL, ClipboardSend: &agentv1.ClipboardSend{Source: src}})
	if err != nil {
		return false, err
	}
	return res.ClipboardIsUrl, nil
}
func (c *Client) prepareClipboard(ctx context.Context, src, dst string, openURL bool) (*agentv1.ClipboardSend, error) {
	send := &agentv1.ClipboardSend{Source: src, Destination: dst, OpenUrl: openURL}
	res, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_CLIPBOARD, ClipboardSend: send})
	if err != nil {
		return nil, err
	}
	if len(res.ClipboardTicket) != 32 {
		return nil, errors.New("L’envoi de texte nécessite une mise à jour du service Atoll.")
	}
	send.Ticket = res.ClipboardTicket
	return send, nil
}
func (c *Client) SendClipboard(ctx context.Context, r *agentv1.ClipboardSend) error {
	_, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SEND_CLIPBOARD, ClipboardSend: r})
	return err
}
func (c *Client) ConnectClipboardURL(ctx context.Context, r *agentv1.ClipboardSend) error {
	_, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CONNECT_CLIPBOARD_URL, ClipboardSend: r})
	return err
}
func (c *Client) DropClipboard(ctx context.Context, r *agentv1.ClipboardSend) error {
	_, err := c.clipboardCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DROP_CLIPBOARD, ClipboardSend: r})
	return err
}

// These responses contain no state for the interface. Keep transfers out of
// exchange's publication lock: a slow guest must not delay rule revocation.
func (c *Client) clipboardCall(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	return ipc.Call(ctx, r)
}

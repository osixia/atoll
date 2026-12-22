// Package gatewayclient connects the Wails backend to the guest gateway, which
// reports the instances whose guest agent is connected and their offers to send
// files to another islet, and receives the number of screens shown of each
// and the answers to their offers.
package gatewayclient

import (
	"context"
	"net"
	"sync"
	"time"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
	"github.com/osixia/atoll/ui/internal/seqpacket"
)

// Client keeps a connection to the gateway and reconnects after failures.
// Callbacks run on the receiving goroutine and must not block.
type Client struct {
	Path       string
	OnInstance func(id string, connected bool)
	// OnOffer receives the offers of the guest agents, checked by the
	// gateway and to be checked again by the receiver (filesend), which
	// does not trust the gateway (ARCHITECTURE.md 7.1). Optional.
	OnOffer  func(*gatewayv1.SendOffer)
	OnUpdate func(*gatewayv1.UpdateCapability)
	// OnConnected is told when the connection to the gateway comes or
	// goes, outside the lock (Connected). Optional.
	OnConnected func(connected bool)

	mu           sync.Mutex
	conn         *net.UnixConn
	screens      map[string]uint32
	sharing      bool
	sharingKnown bool
	// regional is the keyboard of this computer, nil before it is known.
	regional *guestagentv1.Regional
}

// SetRegional gives the islets the keyboard of this computer, an XKB layout
// and variant, and its time zone, possibly empty: kept, given again after a
// reconnection, sent only when they change. The gateway checks them again.
func (c *Client) SetRegional(layout, variant, zone string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.regional != nil && c.regional.KeyboardLayout == layout && c.regional.KeyboardVariant == variant && c.regional.TimeZone == zone {
		return
	}
	c.regional = &guestagentv1.Regional{KeyboardLayout: layout, KeyboardVariant: variant, TimeZone: zone}
	if c.conn != nil {
		c.writeRegional(c.conn)
	}
}

// Resumed tells the gateway that the islet id resumes after a pause, for it
// to give it the time of the computer; nothing when not connected, the
// islet gets it at its next connection.
func (c *Client) Resumed(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := seqpacket.Write(c.conn, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Resumed{Resumed: &gatewayv1.Resumed{InstanceId: id}}}); err != nil {
		c.conn.Close()
	}
}

func (c *Client) writeRegional(conn *net.UnixConn) {
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := seqpacket.Write(conn, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Regional{Regional: c.regional}}); err != nil {
		conn.Close()
	}
}

// SetSharing publishes an advisory menu visibility flag only when it changes.
func (c *Client) SetSharing(available bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sharingKnown && c.sharing == available {
		return
	}
	c.sharing, c.sharingKnown = available, true
	if c.conn != nil {
		c.writeSharing(c.conn)
	}
}

func (c *Client) writeSharing(conn *net.UnixConn) {
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := seqpacket.Write(conn, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_Sharing{Sharing: &guestagentv1.Sharing{Available: c.sharing}}}); err != nil {
		conn.Close()
	}
}

// SetScreens gives the number of screens shown of an instance. It is kept and
// given again after a reconnection.
func (c *Client) SetScreens(viewer context.Context, id string, count int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A readiness notice from a replaced viewer must not undo the new layout.
	if viewer.Err() != nil {
		return
	}
	if c.screens == nil {
		c.screens = map[string]uint32{}
	}
	c.screens[id] = uint32(count)
	if c.conn != nil {
		c.write(c.conn, id, uint32(count))
	}
}

func (c *Client) write(conn *net.UnixConn, id string, count uint32) {
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := seqpacket.Write(conn, &gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_SetScreens{SetScreens: &gatewayv1.SetScreens{InstanceId: id, Count: count}}}); err != nil {
		conn.Close()
	}
}

// CloseOffer ends the open offer of a guest agent; without a connection the
// gateway still has it, and sends it again once connected.
func (c *Client) CloseOffer(id string, offer uint32, sent bool) {
	c.send(&gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_CloseOffer{CloseOffer: &gatewayv1.CloseOffer{InstanceId: id, OfferId: offer, Sent: sent}}})
}

// OpenFiles tells a guest agent that its files port is open for a send.
func (c *Client) OpenFiles(id string) {
	c.send(&gatewayv1.UiMessage{Message: &gatewayv1.UiMessage_OpenFiles{OpenFiles: &gatewayv1.OpenFiles{InstanceId: id}}})
}

func (c *Client) send(m *gatewayv1.UiMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	if err := seqpacket.Write(c.conn, m); err != nil {
		c.conn.Close()
	}
}

// Connected reports the local gateway connection, independently of guests.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// Run connects and receives events until ctx ends.
func (c *Client) Run(ctx context.Context) {
	for ctx.Err() == nil {
		conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: c.Path, Net: "unixpacket"})
		if err == nil {
			c.mu.Lock()
			c.conn = conn
			if c.sharingKnown {
				c.writeSharing(conn)
			}
			if c.regional != nil {
				c.writeRegional(conn)
			}
			for id, count := range c.screens {
				c.write(conn, id, count)
			}
			c.mu.Unlock()
			if c.OnConnected != nil {
				c.OnConnected(true)
			}
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			c.receive(conn)
			stop()
			conn.Close()
			c.mu.Lock()
			c.conn = nil
			c.mu.Unlock()
			if c.OnConnected != nil {
				c.OnConnected(false)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (c *Client) receive(conn *net.UnixConn) {
	connected := map[string]bool{}
	defer func() {
		for id := range connected {
			c.OnInstance(id, false)
		}
	}()
	for {
		var m gatewayv1.GatewayMessage
		if err := seqpacket.Read(conn, &m); err != nil {
			return
		}
		switch {
		case m.GetInstanceConnected() != nil:
			id := m.GetInstanceConnected().GetInstanceId()
			connected[id] = true
			c.OnInstance(id, true)
			if c.OnUpdate != nil {
				c.OnUpdate(&gatewayv1.UpdateCapability{InstanceId: id, Capability: m.GetInstanceConnected().Update})
			}
		case m.GetInstanceDisconnected() != nil:
			id := m.GetInstanceDisconnected().GetInstanceId()
			delete(connected, id)
			c.OnInstance(id, false)
		case m.GetSendOffer() != nil:
			if c.OnOffer != nil {
				c.OnOffer(m.GetSendOffer())
			}
		case m.GetUpdate() != nil:
			if c.OnUpdate != nil {
				c.OnUpdate(m.GetUpdate())
			}
		default:
			return
		}
	}
}

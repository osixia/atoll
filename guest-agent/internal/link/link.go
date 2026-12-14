// Package link keeps the guest end of the guest agent channel: it opens the port, says
// Hello, receives the number of screens the host shows, and carries the offers
// to send files to another islet (ARCHITECTURE.md 11.7).
package link

import (
	"context"
	"errors"
	"io"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/regional"
)

const (
	// minProtocolVersion is the oldest version it accepts from a host.
	minProtocolVersion = 3
	// filesProtocolVersion is the first version that carries the sends.
	filesProtocolVersion = 5
	// regionalProtocolVersion is the first version that carries the
	// keyboard of the computer.
	regionalProtocolVersion = 8
	// maxScreens bounds the number of screens the host may ask.
	maxScreens = 16
)

// ErrUnavailable: the host is not connected, or does not take sends.
var ErrUnavailable = errors.New("the host does not take sends now")

// Port is a duplex channel to the host, such as a virtio-serial device.
type Port interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// Session reconnects to the host and reports whether it is connected.
type Session struct {
	Update      *updatev1.Capability
	Open        func(ctx context.Context) (Port, error)
	OnConnected func(connected bool)
	// OnScreens receives the number of screens the host shows; it must not
	// block. Optional.
	OnScreens func(count int)
	// OnSharing controls menu visibility only, never transfer authorization.
	OnSharing func(bool)
	// OnRegional receives the keyboard of the computer, an XKB layout and
	// variant, and its time zone, possibly empty, already checked; it must
	// not block. Optional.
	OnRegional func(layout, variant, zone string)
	// OnClock receives the time of the computer, in milliseconds since 1970,
	// already within bounds; it must not block. Optional.
	OnClock func(unixMillis int64)
	// OnSendClosed and OnFilesOpen receive the end of an offer and the
	// opening of the files port; they must not block. Optional.
	OnSendClosed func(offerID uint32)
	OnFilesOpen  func()

	mu      sync.Mutex
	port    Port // connected port, nil otherwise
	version uint32
}

func (s *Session) AnnounceUpdate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.port == nil || s.version < 6 || s.Update == nil {
		return ErrUnavailable
	}
	return write(s.port, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Update{Update: s.Update}})
}

func (s *Session) SetUpdate(c *updatev1.Capability) { s.mu.Lock(); s.Update = c; s.mu.Unlock() }
func (s *Session) updateCapability() *updatev1.Capability {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Update
}

func write(port Port, m *guestagentv1.GuestMessage) error {
	_ = port.SetWriteDeadline(time.Now().Add(time.Second))
	return frame.Write(port, m, frame.MaxGuestAgentSize)
}

// Offer sends an offer to the host, connected with protocol version 5 at
// least.
func (s *Session) Offer(o *guestagentv1.SendOffer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.port == nil || s.version < filesProtocolVersion {
		return ErrUnavailable
	}
	return write(s.port, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_SendOffer{SendOffer: o}})
}

// Run keeps the session open until ctx ends.
func (s *Session) Run(ctx context.Context) {
	if s.OnSharing != nil {
		s.OnSharing(false)
	}
	last := ""
	// Each second, the same failure is told once.
	tell := func(err error) {
		if err != nil && err.Error() != last {
			last = err.Error()
			log.Printf("guest agent channel: %v", err)
		}
	}
	for ctx.Err() == nil {
		port, err := s.Open(ctx)
		tell(err)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { port.Close() })
			tell(s.serve(port))
			stop()
			s.mu.Lock()
			s.port = nil
			s.mu.Unlock()
			port.Close()
			s.OnConnected(false)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// serve says Hello, then receives the messages of the host until the end of
// the channel.
func (s *Session) serve(port Port) error {
	if s.OnSharing != nil {
		s.OnSharing(false)
		defer s.OnSharing(false)
	}
	if err := write(port, &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: ProtocolVersion, Update: s.updateCapability()}}}); err != nil {
		return err
	}
	_ = port.SetReadDeadline(time.Now().Add(5 * time.Second))
	var welcome guestagentv1.HostMessage
	if err := frame.Read(port, &welcome, frame.MaxGuestAgentSize, nil); err != nil {
		return err
	}
	v := welcome.GetWelcome().GetProtocolVersion()
	if v < minProtocolVersion || v > ProtocolVersion {
		return errors.New("unexpected welcome")
	}
	s.mu.Lock()
	s.port, s.version = port, v
	s.mu.Unlock()
	s.OnConnected(true)
	for {
		_ = port.SetReadDeadline(time.Time{})
		var m guestagentv1.HostMessage
		if err := frame.Read(port, &m, frame.MaxGuestAgentSize, func() {
			_ = port.SetReadDeadline(time.Now().Add(2 * time.Second))
		}); err != nil {
			return err
		}
		if err := s.handle(&m, v); err != nil {
			return err
		}
	}
}

func (s *Session) handle(m *guestagentv1.HostMessage, version uint32) error {
	switch {
	case m.GetSharing() != nil && version >= 7:
		if s.OnSharing != nil {
			s.OnSharing(m.GetSharing().GetAvailable())
		}
	case m.GetRegional() != nil && version >= regionalProtocolVersion:
		r := m.GetRegional()
		if !regional.ValidKeyboard(r.GetKeyboardLayout(), r.GetKeyboardVariant()) || r.GetTimeZone() != "" && !regional.ValidTimeZone(r.GetTimeZone()) {
			return errors.New("unexpected host message")
		}
		if s.OnRegional != nil {
			s.OnRegional(r.GetKeyboardLayout(), r.GetKeyboardVariant(), r.GetTimeZone())
		}
	case m.GetClock() != nil && version >= regionalProtocolVersion:
		ms := m.GetClock().GetUnixMillis()
		if !regional.ValidTime(ms) {
			return errors.New("unexpected host message")
		}
		if s.OnClock != nil {
			s.OnClock(ms)
		}
	case m.GetScreens() != nil:
		count := m.GetScreens().GetCount()
		if count < 1 || count > maxScreens {
			return errors.New("unexpected host message")
		}
		if s.OnScreens != nil {
			s.OnScreens(int(count))
		}
	case m.GetSendClosed() != nil && version >= filesProtocolVersion:
		if s.OnSendClosed != nil {
			s.OnSendClosed(m.GetSendClosed().GetOfferId())
		}
	case m.GetFilesOpen() != nil && version >= filesProtocolVersion:
		if s.OnFilesOpen != nil {
			s.OnFilesOpen()
		}
	default:
		return errors.New("unexpected host message")
	}
	return nil
}

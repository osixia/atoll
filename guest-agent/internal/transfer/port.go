package transfer

import (
	"errors"
	"fmt"
	"io"
	"time"

	"context"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/weburl"
	"github.com/osixia/atoll/guest-agent/internal/desktop"
)

const (
	// frameTimeout bounds a frame once its first byte arrived, and a write.
	frameTimeout = 30 * time.Second
	// idleTimeout bounds the wait between two messages of a send: the relay
	// of the host passes the stream as it comes, and the source reads its
	// own disk.
	idleTimeout = 2 * time.Minute
)

// Port is a duplex channel to the host, such as a virtio-serial device.
type Port interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// portError marks a failure of the port itself, after which nothing more can
// be said to the host.
type portError struct{ error }

func (e portError) Unwrap() error { return e.error }

func writeGuest(port Port, m *filesv1.GuestMessage) error {
	_ = port.SetWriteDeadline(time.Now().Add(frameTimeout))
	if err := frame.Write(port, m, files.MaxFrame); err != nil {
		return portError{err}
	}
	return nil
}

func readHost(port Port) (*filesv1.HostMessage, error) {
	_ = port.SetReadDeadline(time.Now().Add(idleTimeout))
	var m filesv1.HostMessage
	if err := frame.Read(port, &m, files.MaxFrame, func() {
		_ = port.SetReadDeadline(time.Now().Add(frameTimeout))
	}); err != nil {
		return nil, portError{err}
	}
	return &m, nil
}

// serve handles one opening of the files port: Hello and Welcome, then Start
// for the plan of the open offer, or Incoming for a send to store.
// pending gives the plan of an offer, nil when it is not the open one.
func serve(port Port, pending func(offerID uint32) *Plan, r *Receiver) error {
	return serveWithUpdate(port, pending, r, nil)
}

var errRefusedUpdate = errors.New("guest update refused")

func serveWithUpdate(port Port, pending func(uint32) *Plan, r *Receiver, update func(Port, *updatev1.Request) error) error {
	if err := writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: files.ProtocolVersion}}}); err != nil {
		return err
	}
	m, err := readHost(port)
	if err != nil {
		return err
	}
	if m.GetWelcome().GetProtocolVersion() != files.ProtocolVersion {
		return errors.New("unexpected welcome")
	}
	if m, err = readHost(port); err != nil {
		return err
	}
	switch {
	case m.GetUpdate() != nil:
		if update == nil {
			return errRefusedUpdate
		}
		return update(port, m.GetUpdate())
	case m.GetStart() != nil:
		plan := pending(m.GetStart().GetOfferId())
		if plan == nil {
			_ = writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Cancel{Cancel: &filesv1.Cancel{}}})
			return errors.New("start of an offer that is not open")
		}
		if err := plan.send(port); err != nil {
			var pe portError
			if !errors.As(err, &pe) {
				_ = writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Cancel{Cancel: &filesv1.Cancel{}}})
			}
			return err
		}
		return nil
	case m.GetIncoming() != nil:
		return r.receive(port, m.GetIncoming())
	case m.GetOpenUrl() != nil:
		b := m.GetOpenUrl().Url
		defer clear(b)
		// Check again inside the destination. Decode/launcher errors never
		// include the address in logs or the response to the relay.
		ok := false
		if weburl.Check(b) == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			open := desktop.OpenWebURL
			if r != nil && r.OpenURL != nil {
				open = r.OpenURL
			}
			ok = open(ctx, b) == nil
			cancel()
		}
		return writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Result{Result: &filesv1.Result{Complete: ok}}})
	}
	return errors.New("unexpected host message")
}

// receive answers an announce, stores the stream and ends with Result.
func (r *Receiver) receive(port Port, in *filesv1.Incoming) error {
	dir := r.Dir
	var id Identity
	if r.Session != nil {
		var err error
		if dir, id, err = r.Session(); err != nil {
			_ = writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Refuse{Refuse: &filesv1.Refuse{Reason: filesv1.Refuse_REASON_FAILED}}})
			return err
		}
		defer release(id)
	}
	return as(id, func() error { return r.receiveIn(dir, port, in) })
}

func (r *Receiver) receiveIn(dir string, port Port, in *filesv1.Incoming) error {
	rc, reason, err := r.prepare(dir, in)
	if err != nil {
		_ = writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Refuse{Refuse: &filesv1.Refuse{Reason: reason}}})
		return err
	}
	defer rc.close()
	if err := writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Ready{Ready: &filesv1.Ready{}}}); err != nil {
		rc.abort()
		return err
	}
	err = rc.run(port)
	if err != nil {
		rc.abort()
	}
	result := &filesv1.Result{Complete: err == nil, Renamed: rc.renamed}
	if werr := writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Result{Result: result}}); err == nil {
		err = werr
	}
	return err
}

func (rc *reception) run(port Port) error {
	for {
		m, err := readHost(port)
		if err != nil {
			return err
		}
		switch {
		case m.GetEntry() != nil:
			err = rc.entry(m.GetEntry())
		case m.GetData() != nil:
			err = rc.data(m.GetData())
		case m.GetPage() != nil:
			err = rc.page(m.GetPage())
		case m.GetDone() != nil:
			return rc.done()
		case m.GetCancel() != nil:
			return errors.New("canceled by the host")
		default:
			err = fmt.Errorf("unexpected host message during a send")
		}
		if err != nil {
			return err
		}
	}
}

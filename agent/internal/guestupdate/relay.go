// Package guestupdate sends a trusted, signed update through a preauthorized
// guest socket. It only runs after the common relay confinement is active.
package guestupdate

import (
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"time"

	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
)

func Run(pkg io.Reader, dst *net.UnixConn, key ed25519.PublicKey) (updatev1.Reply_Status, error) {
	fail := func() (updatev1.Reply_Status, error) {
		return updatev1.Reply_STATUS_FAILED, errors.New("guest update failed")
	}
	h, m, err := guestpackage.ReadHeader(pkg, key)
	if err != nil {
		return fail()
	}
	_ = dst.SetDeadline(time.Now().Add(75 * time.Second))
	var hello filesv1.GuestMessage
	if frame.Read(dst, &hello, 64, nil) != nil || hello.GetHello().GetProtocolVersion() != files.ProtocolVersion {
		return fail()
	}
	if frame.Write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Welcome{Welcome: &filesv1.Welcome{ProtocolVersion: files.ProtocolVersion}}}, 64) != nil {
		return fail()
	}
	write := func(r *updatev1.Request) error {
		return frame.Write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Update{Update: r}}, guestpackage.MaxFrame+64)
	}
	read := func() (updatev1.Reply_Status, error) {
		var r filesv1.GuestMessage
		if frame.Read(dst, &r, 64, nil) != nil || r.GetUpdate() == nil {
			return updatev1.Reply_STATUS_FAILED, errors.New("guest update failed")
		}
		return r.GetUpdate().Status, nil
	}
	if write(&updatev1.Request{Body: &updatev1.Request_Header{Header: h}}) != nil {
		return fail()
	}
	status, err := read()
	if err != nil {
		return fail()
	}
	if status != updatev1.Reply_STATUS_READY {
		if status == updatev1.Reply_STATUS_UNCHANGED || status == updatev1.Reply_STATUS_BUSY || status == updatev1.Reply_STATUS_REFUSED {
			return status, nil
		}
		return fail()
	}
	buf := make([]byte, guestpackage.Chunk)
	left := m.Size
	for left > 0 {
		n := min(uint64(len(buf)), left)
		if _, err := io.ReadFull(pkg, buf[:n]); err != nil {
			return fail()
		}
		if write(&updatev1.Request{Body: &updatev1.Request_Chunk{Chunk: buf[:n]}}) != nil {
			return fail()
		}
		left -= n
	}
	var extra [1]byte
	if n, err := pkg.Read(extra[:]); n != 0 || err != io.EOF {
		return fail()
	}
	if write(&updatev1.Request{Body: &updatev1.Request_Done{Done: true}}) != nil {
		return fail()
	}
	status, err = read()
	if err != nil {
		return fail()
	}
	if status != updatev1.Reply_STATUS_INSTALLED && status != updatev1.Reply_STATUS_REFUSED && status != updatev1.Reply_STATUS_FAILED {
		return fail()
	}
	return status, nil
}

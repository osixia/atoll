// Package seqpacket exchanges one Protobuf message per SOCK_SEQPACKET packet
// on Unix sockets local to the host.
package seqpacket

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/contracts/strict"
)

// MaxSize bounds messages between the gateway and the Wails backend.
const MaxSize = 64 * 1024

// Read receives one packet and strictly decodes it into m.
func Read(c *net.UnixConn, m proto.Message) error {
	buf := make([]byte, MaxSize+1)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("empty packet")
	}
	// A larger packet is truncated to the buffer size by the kernel.
	if n > MaxSize {
		return fmt.Errorf("packet exceeds %d bytes", MaxSize)
	}
	return strict.Unmarshal(buf[:n], m)
}

// Write sends m as one packet.
func Write(c *net.UnixConn, m proto.Message) error {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) == 0 || len(b) > MaxSize {
		return fmt.Errorf("message size %d out of bounds", len(b))
	}
	_, err = c.Write(b)
	return err
}

// PeerUID returns the user ID of the process on the other end of c.
func PeerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

package usbvm

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
)

// Types of the HCI packets on a serial line (H4), the Bluetooth stream of
// the VM (usbvmv1.Bluetooth).
const (
	H4Command = 0x01
	H4ACL     = 0x02
	H4SCO     = 0x03
	H4Event   = 0x04
	H4ISO     = 0x05
)

// h4Headers is the header of each type of packet, whose last one or two
// bytes, little endian, are the length of the payload that follows: the
// opcode of a command, the handle of an ACL, SCO or ISO packet, the code of
// an event, then the length.
var h4Headers = map[byte]struct {
	size int
	wide bool
}{
	H4Command: {3, false},
	H4ACL:     {4, true},
	H4SCO:     {3, false},
	H4Event:   {2, false},
	H4ISO:     {4, true},
}

// ReadH4 reads one HCI packet from r, its type byte first, and checks that
// its type is one of types; the length its header declares, at most 64 KiB,
// bounds what is read. It returns the packet with its type byte, as the
// kernel takes it.
func ReadH4(r *bufio.Reader, types ...byte) ([]byte, error) {
	t, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	h, ok := h4Headers[t]
	if !ok || !slices.Contains(types, t) {
		return nil, fmt.Errorf("HCI packet type %#x", t)
	}
	header := make([]byte, 1+h.size)
	header[0] = t
	if _, err := io.ReadFull(r, header[1:]); err != nil {
		return nil, noEOF(err)
	}
	length := int(header[h.size])
	if h.wide {
		length = int(binary.LittleEndian.Uint16(header[h.size-1:]))
		if t == H4ISO {
			length &= 0x3fff // the two high bits are flags
		}
	}
	packet := append(header, make([]byte, length)...)
	if _, err := io.ReadFull(r, packet[len(header):]); err != nil {
		return nil, noEOF(err)
	}
	return packet, nil
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

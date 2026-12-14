// Package frame reads and writes length-prefixed Protobuf messages on byte
// streams such as virtio-serial ports.
//
// A frame is a 4-byte big-endian payload length followed by the payload.
package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/contracts/strict"
)

// MaxGuestAgentSize bounds guest agent frames in both directions.
const MaxGuestAgentSize = 4096

var ErrSize = errors.New("frame size out of bounds")

// Write marshals m and writes it as a single frame.
func Write(w io.Writer, m proto.Message, maxSize int) error {
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	if len(payload) == 0 || len(payload) > maxSize {
		return ErrSize
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	_, err = w.Write(buf)
	return err
}

// Read reads one frame and strictly decodes it into m. started, if set, is
// called after the first byte arrives so the caller can bound the time
// allowed for the rest of the frame.
func Read(r io.Reader, m proto.Message, maxSize int, started func()) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return err
	}
	if started != nil {
		started()
	}
	if _, err := io.ReadFull(r, header[1:]); err != nil {
		return noEOF(err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > uint32(maxSize) {
		return fmt.Errorf("%w: %d", ErrSize, size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return noEOF(err)
	}
	return strict.Unmarshal(payload, m)
}

// A stream that ends inside a frame is truncated, not cleanly closed.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

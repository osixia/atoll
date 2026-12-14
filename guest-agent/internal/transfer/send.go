package transfer

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/osixia/atoll/contracts/files"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

// ErrChanged: a file is no longer what the offer announced.
var ErrChanged = errors.New("file changed since the offer")

// send writes the entries of the plan, then Done. On a local failure, such as
// a file changed since the offer, serve sends Cancel: the destination removes
// what it wrote, since a send is complete or nothing.
func (p *Plan) send(port Port) error {
	buf := make([]byte, files.MaxChunk)
	for _, e := range p.entries {
		if err := p.sendEntry(port, e, buf); err != nil {
			return err
		}
	}
	return writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Done{Done: &filesv1.Done{}}})
}

func (p *Plan) sendEntry(port Port, e entry, buf []byte) error {
	var f *os.File
	if e.kind == filesv1.Entry_KIND_FILE {
		var err error
		if err = as(p.id, func() (err error) { f, err = openRegular(e.local); return err }); err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || uint64(info.Size()) != e.size {
			return fmt.Errorf("%w: %s", ErrChanged, e.local)
		}
	}
	if err := writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Entry{Entry: &filesv1.Entry{
		Path: e.path, Kind: e.kind, Size: e.size}}}); err != nil {
		return err
	}
	for left := e.size; left > 0; {
		n := min(left, uint64(len(buf)))
		if _, err := io.ReadFull(f, buf[:n]); err != nil {
			// Shorter than when it was opened.
			return fmt.Errorf("%w: %s: %v", ErrChanged, e.local, err)
		}
		if err := writeGuest(port, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Data{Data: &filesv1.Data{Chunk: buf[:n]}}}); err != nil {
			return err
		}
		left -= n
	}
	return nil
}

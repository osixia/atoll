package updater

import (
	"crypto/ed25519"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"

	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
)

// Bootstrap is called only by the administrative installer. Trust-key
// rotation is explicit, never supplied by an incoming update.
func Bootstrap(packagePath, keyPath string) error {
	key, err := readBounded(keyPath, ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errRefused
	}
	if err := os.MkdirAll(DefaultBase, 0755); err != nil {
		return err
	}
	f, err := openRead(packagePath)
	if err != nil {
		return err
	}
	defer f.Close()
	h, m, err := guestpackage.ReadHeader(f, key)
	if err != nil || m.System != runtime.GOOS || m.Architecture != runtime.GOARCH {
		return errRefused
	}
	bodyOffset, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if err := guestpackage.CopyBody(io.Discard, f, m); err != nil {
		return err
	}
	if _, err := f.Seek(bodyOffset, io.SeekStart); err != nil {
		return err
	}
	pinned := filepath.Join(DefaultBase, "update-key.pub")
	if old, err := readBounded(pinned, ed25519.PublicKeySize); err == nil {
		if string(old) != string(key) {
			return errRefused
		}
	} else if os.IsNotExist(err) {
		if err := atomicWrite(pinned, key, 0644); err != nil {
			return err
		}
	} else {
		return err
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s := &Store{Base: DefaultBase}
	done := make(chan struct{})
	go func() { s.Serve(b); b.Close(); close(done) }()
	if err := frame.Write(a, &updatev1.Request{Body: &updatev1.Request_Header{Header: h}}, guestpackage.MaxHeader+128); err != nil {
		return err
	}
	var response updatev1.Reply
	if frame.Read(a, &response, 64, nil) != nil {
		return errRefused
	}
	if response.Status == updatev1.Reply_STATUS_UNCHANGED {
		<-done
		return nil
	}
	if response.Status != updatev1.Reply_STATUS_READY {
		return errRefused
	}
	buf := make([]byte, guestpackage.Chunk)
	left := m.Size
	for left > 0 {
		n := min(uint64(len(buf)), left)
		if _, err := io.ReadFull(f, buf[:n]); err != nil {
			return err
		}
		if err := frame.Write(a, &updatev1.Request{Body: &updatev1.Request_Chunk{Chunk: buf[:n]}}, guestpackage.MaxFrame); err != nil {
			return err
		}
		left -= n
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return errRefused
	}
	if frame.Write(a, &updatev1.Request{Body: &updatev1.Request_Done{Done: true}}, 64) != nil {
		return errRefused
	}
	if frame.Read(a, &response, 64, nil) != nil || response.Status != updatev1.Reply_STATUS_INSTALLED {
		return errRefused
	}
	<-done
	return s.Activate()
}

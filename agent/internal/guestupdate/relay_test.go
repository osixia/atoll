package guestupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
)

func TestRelaySendsOnlySignedPackageAndStrictGuestReplies(t *testing.T) {
	for _, result := range []updatev1.Reply_Status{updatev1.Reply_STATUS_INSTALLED, updatev1.Reply_STATUS_BUSY, updatev1.Reply_STATUS_REFUSED} {
		t.Run(result.String(), func(t *testing.T) {
			pub, key, _ := ed25519.GenerateKey(rand.Reader)
			body := bytes.Repeat([]byte("native"), 20000)
			sum := sha256.Sum256(body)
			h, e := guestpackage.Sign(&updatev1.Manifest{Product: guestpackage.Product, System: "linux", Architecture: "amd64", Sequence: 2, Version: "test", Size: uint64(len(body)), Sha256: sum[:], UpdaterProtocol: guestpackage.Protocol}, key)
			if e != nil {
				t.Fatal(e)
			}
			var pkg bytes.Buffer
			_ = frame.Write(&pkg, h, guestpackage.MaxHeader)
			pkg.Write(body)
			fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
			if e != nil {
				t.Fatal(e)
			}
			pair := make([]*net.UnixConn, 2)
			for i, fd := range fds {
				f := os.NewFile(uintptr(fd), "socket")
				c, e := net.FileConn(f)
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
				pair[i] = c.(*net.UnixConn)
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(time.Second))
			}
			guestDone := make(chan error, 1)
			go func() {
				c := pair[1]
				if e := frame.Write(c, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: files.ProtocolVersion}}}, 64); e != nil {
					guestDone <- e
					return
				}
				var in filesv1.HostMessage
				if e := frame.Read(c, &in, 64, nil); e != nil {
					guestDone <- e
					return
				}
				if e := frame.Read(c, &in, guestpackage.MaxFrame+64, nil); e != nil {
					guestDone <- e
					return
				}
				if _, e := guestpackage.Verify(in.GetUpdate().GetHeader(), pub); e != nil {
					guestDone <- e
					return
				}
				status := result
				if result == updatev1.Reply_STATUS_INSTALLED {
					status = updatev1.Reply_STATUS_READY
				}
				if e := frame.Write(c, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Update{Update: &updatev1.Reply{Status: status}}}, 64); e != nil {
					guestDone <- e
					return
				}
				if status != updatev1.Reply_STATUS_READY {
					guestDone <- nil
					return
				}
				var out bytes.Buffer
				for {
					if e := frame.Read(c, &in, guestpackage.MaxFrame+64, nil); e != nil {
						guestDone <- e
						return
					}
					r := in.GetUpdate()
					if r.GetDone() {
						break
					}
					out.Write(r.GetChunk())
				}
				if !bytes.Equal(out.Bytes(), body) {
					guestDone <- guestpackage.ErrInvalid
					return
				}
				guestDone <- frame.Write(c, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Update{Update: &updatev1.Reply{Status: result}}}, 64)
			}()
			status, e := Run(&pkg, pair[0], pub)
			if e != nil || status != result {
				t.Fatalf("%v %v", status, e)
			}
			if e := <-guestDone; e != nil {
				t.Fatal(e)
			}
		})
	}
}

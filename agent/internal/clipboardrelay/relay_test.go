package clipboardrelay

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	relayv1 "github.com/osixia/atoll/agent/internal/clipboardrelayproto/v1"
	"github.com/osixia/atoll/contracts/clipboard"
	"github.com/osixia/atoll/contracts/frame"
	clipboardv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/clipboard/v1"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	"google.golang.org/protobuf/proto"
)

func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var pair [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "socket")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = c.(*net.UnixConn)
		t.Cleanup(func() { c.Close() })
	}
	return pair[0], pair[1]
}
func controlPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	c, f, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	peer, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); peer.Close() })
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	return c, peer.(*net.UnixConn)
}
func running(t *testing.T, text []byte) (*net.UnixConn, <-chan error) {
	return runningMode(t, text, "clipboard")
}
func runningMode(t *testing.T, text []byte, mode string) (*net.UnixConn, <-chan error) {
	t.Helper()
	src, guest := unixPair(t)
	control, peer := controlPair(t)
	go func() {
		var request clipboardv1.Request
		if frame.Read(guest, &request, clipboard.MaxFrame, nil) != nil {
			return
		}
		if request.Action != clipboardv1.Request_ACTION_READ {
			return
		}
		_ = frame.Write(guest, &clipboardv1.Response{Ok: true, Text: text}, clipboard.MaxFrame)
	}()
	done := make(chan error, 1)
	go func() { done <- RunMode(src, peer, mode) }()
	return control, done
}

func TestURLInspectionOnlyReportsStatus(t *testing.T) {
	for _, s := range []string{"https://example.org/secret?token=123", "texte", "https://example.org\nmore", "file:///a"} {
		c, done := runningMode(t, []byte(s), "clipboard-inspect")
		err := ReadReport(c, relayv1.Report_STATUS_CAPTURED)
		if (err == nil) != (s == "https://example.org/secret?token=123") {
			t.Fatalf("wrong inspection for %q", s)
		}
		<-done // The inspection ends immediately, no staged contents or lease.
	}
}

func TestURLDeliveryUsesGuestProtocolAndNoClipboardLease(t *testing.T) {
	for _, test := range []struct {
		name     string
		version  uint32
		complete bool
		extra    uint32
		success  bool
	}{
		{"opens", 1, true, 0, true}, {"old protocol", 0, false, 0, false}, {"refused", 1, false, 0, false}, {"unexpected counts", 1, true, 1, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			url := "https://example.org/a?private=123"
			control, done := runningMode(t, []byte(url), "clipboard-url")
			if err := ReadReport(control, relayv1.Report_STATUS_CAPTURED); err != nil {
				t.Fatal(err)
			}
			dst, guest := unixPair(t)
			_ = guest.SetDeadline(time.Now().Add(time.Second))
			guestDone := make(chan error, 1)
			go func() {
				defer guest.Close()
				err := frame.Write(guest, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: test.version}}}, 64)
				if err != nil {
					guestDone <- err
					return
				}
				if test.version != 1 {
					guestDone <- nil
					return
				}
				var m filesv1.HostMessage
				if err = frame.Read(guest, &m, 64, nil); err != nil {
					guestDone <- err
					return
				}
				if m.GetWelcome().GetProtocolVersion() != 1 {
					guestDone <- errRefused
					return
				}
				if err = frame.Read(guest, &m, 9000, nil); err != nil {
					guestDone <- err
					return
				}
				if string(m.GetOpenUrl().GetUrl()) != url {
					guestDone <- errRefused
					return
				}
				guestDone <- frame.Write(guest, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Result{Result: &filesv1.Result{Complete: test.complete, Renamed: test.extra}}}, 64)
			}()
			if err := Deliver(control, dst); err != nil {
				t.Fatal(err)
			}
			if got := ReadReport(control, relayv1.Report_STATUS_DELIVERED) == nil; got != test.success {
				t.Fatal("wrong delivery result")
			}
			if got := <-done; (got == nil) != test.success {
				t.Fatalf("relay error %v", got)
			}
			if err := <-guestDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestTextRoundTripAndLeaseEndsWithControl(t *testing.T) {
	text := []byte("Facture été\n\t🏝️")
	control, done := running(t, text)
	if err := ReadReport(control, relayv1.Report_STATUS_CAPTURED); err != nil {
		t.Fatal(err)
	}
	dst, guest := unixPair(t)
	got := make(chan []byte, 1)
	go func() {
		var r clipboardv1.Request
		if frame.Read(guest, &r, clipboard.MaxFrame, nil) != nil {
			return
		}
		got <- r.Text
		_ = frame.Write(guest, &clipboardv1.Response{Ok: true}, clipboard.MaxFrame)
	}()
	if err := Deliver(control, dst); err != nil {
		t.Fatal(err)
	}
	if err := ReadReport(control, relayv1.Report_STATUS_DELIVERED); err != nil {
		t.Fatal(err)
	}
	if b := <-got; !bytes.Equal(b, text) {
		t.Fatal("wrong text")
	}
	// Drop the agent's destination copy, as if its process died. Only the
	// inherited worker descriptor now keeps the clipboard lease alive.
	dst.Close()
	control.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay survived controller loss")
	}
	_ = guest.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := guest.Read(b[:]); err == nil {
		t.Fatal("destination lease survived controller loss")
	}
}
func TestControlReceivesOnlyStatuses(t *testing.T) {
	secret := []byte("do-not-send-this-to-the-agent")
	control, done := running(t, secret)
	var data [MaxControl + 1]byte
	n, err := control.Read(data[:])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(secret)
	expected, _ := proto.Marshal(&relayv1.Report{Status: relayv1.Report_STATUS_CAPTURED, Size: uint32(len(secret)), Sha256: sum[:]})
	if !bytes.Equal(data[:n], expected) || bytes.Contains(data[:n], secret) {
		t.Fatal("control carried contents")
	}
	control.Close()
	<-done
}

// An address gives the host name alone, an inspection nothing: never the
// path, query, fragment, credentials or port.
func TestCapturedAddressGivesOnlyItsHost(t *testing.T) {
	for mode, want := range map[string]string{"clipboard-url": "example.org", "clipboard-inspect": ""} {
		address := []byte("https://Example.org:8443/private/path?token=secret#frag")
		control, done := runningMode(t, address, mode)
		var data [MaxControl + 1]byte
		n, err := control.Read(data[:])
		if err != nil {
			t.Fatal(err)
		}
		var r relayv1.Report
		if err := proto.Unmarshal(data[:n], &r); err != nil {
			t.Fatal(err)
		}
		if r.Status != relayv1.Report_STATUS_CAPTURED || r.Host != want || r.Size != 0 || len(r.Sha256) != 0 {
			t.Fatalf("%s: report %v", mode, &r)
		}
		for _, part := range []string{"private", "token", "secret", "frag", "8443"} {
			if bytes.Contains(data[:n], []byte(part)) {
				t.Fatalf("%s: control carried %q", mode, part)
			}
		}
		control.Close()
		<-done
	}
}
func TestInvalidTextNeverCaptured(t *testing.T) {
	for _, text := range [][]byte{nil, []byte("bad\x00text"), []byte("\u202e"), {0xff}, bytes.Repeat([]byte{'x'}, clipboard.MaxText+1)} {
		control, done := running(t, text)
		if ReadReport(control, relayv1.Report_STATUS_CAPTURED) == nil {
			t.Fatal("accepted invalid text")
		}
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("invalid text succeeded")
			}
		case <-time.After(time.Second):
			t.Fatal("relay stuck")
		}
	}
}
func TestOversizedSourceFrameFailsBeforeAllocation(t *testing.T) {
	src, guest := unixPair(t)
	control, peer := controlPair(t)
	done := make(chan error, 1)
	go func() { done <- Run(src, peer) }()
	var request clipboardv1.Request
	_ = frame.Read(guest, &request, clipboard.MaxFrame, nil)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], 1<<30)
	_, _ = guest.Write(header[:])
	if ReadReport(control, relayv1.Report_STATUS_CAPTURED) == nil {
		t.Fatal("accepted oversized source frame")
	}
	if err := <-done; err == nil {
		t.Fatal("oversized frame succeeded")
	}
}
func TestUnknownSourceFieldsRejected(t *testing.T) {
	src, guest := unixPair(t)
	control, peer := controlPair(t)
	go func() { _ = Run(src, peer) }()
	var request clipboardv1.Request
	_ = frame.Read(guest, &request, clipboard.MaxFrame, nil)
	response := &clipboardv1.Response{Ok: true, Text: []byte("secret")}
	response.ProtoReflect().SetUnknown([]byte{0x18, 1})
	_ = frame.Write(guest, response, clipboard.MaxFrame)
	if ReadReport(control, relayv1.Report_STATUS_CAPTURED) == nil {
		t.Fatal("unknown source field accepted")
	}
}
func TestDestinationResponseMustContainNoText(t *testing.T) {
	control, done := running(t, []byte("secret"))
	if err := ReadReport(control, relayv1.Report_STATUS_CAPTURED); err != nil {
		t.Fatal(err)
	}
	dst, guest := unixPair(t)
	go func() {
		var request clipboardv1.Request
		_ = frame.Read(guest, &request, clipboard.MaxFrame, nil)
		_ = frame.Write(guest, &clipboardv1.Response{Ok: true, Text: []byte("not an acknowledgement")}, clipboard.MaxFrame)
	}()
	_ = Deliver(control, dst)
	if ReadReport(control, relayv1.Report_STATUS_DELIVERED) == nil {
		t.Fatal("destination sent content to agent")
	}
	if err := <-done; err == nil {
		t.Fatal("invalid destination acknowledged")
	}
}

func TestControlRejectsWrongDescriptorCountAndTruncation(t *testing.T) {
	for _, count := range []int{0, 2, 20} {
		control, peer := controlPair(t)
		a, b := unixPair(t)
		_ = b
		f, err := a.File()
		if err != nil {
			t.Fatal(err)
		}
		command, _ := proto.Marshal(&relayv1.Command{Deliver: true})
		fds := make([]int, count)
		for i := range fds {
			fds[i] = int(f.Fd())
		}
		var rights []byte
		if count > 0 {
			rights = syscall.UnixRights(fds...)
		}
		_, _, err = control.WriteMsgUnix(command, rights, nil)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if dst, err := destination(peer); err == nil {
			dst.Close()
			t.Fatalf("accepted %d descriptors", count)
		}
	}
	control, peer := controlPair(t)
	_, _ = control.Write(bytes.Repeat([]byte{1}, MaxControl+1))
	if ReadReport(peer, relayv1.Report_STATUS_CAPTURED) == nil {
		t.Fatal("accepted oversized report")
	}
}
func TestControlRejectsDescriptorsInReports(t *testing.T) {
	control, peer := controlPair(t)
	a, _ := unixPair(t)
	f, _ := a.File()
	defer f.Close()
	report, _ := proto.Marshal(&relayv1.Report{Status: relayv1.Report_STATUS_CAPTURED})
	_, _, _ = control.WriteMsgUnix(report, syscall.UnixRights(int(f.Fd())), nil)
	if ReadReport(peer, relayv1.Report_STATUS_CAPTURED) == nil {
		t.Fatal("accepted descriptor in report")
	}
}

func TestControlRejectsUnknownFieldsAndStatuses(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		control, peer := controlPair(t)
		report := &relayv1.Report{Status: relayv1.Report_Status(99)}
		if unknown {
			report.Status = relayv1.Report_STATUS_CAPTURED
			report.ProtoReflect().SetUnknown([]byte{0x78, 1}) // field 15, varint
		}
		b, _ := proto.Marshal(report)
		_, _ = control.Write(b)
		if ReadReport(peer, relayv1.Report_STATUS_CAPTURED) == nil {
			t.Fatal("unknown relay metadata accepted")
		}
	}
}
func TestNonSocketDestinationRefused(t *testing.T) {
	control, peer := controlPair(t)
	f, err := os.Create(filepath.Join(t.TempDir(), "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	command, _ := proto.Marshal(&relayv1.Command{Deliver: true})
	_, _, _ = control.WriteMsgUnix(command, syscall.UnixRights(int(f.Fd())), nil)
	if dst, err := destination(peer); err == nil {
		dst.Close()
		t.Fatal("accepted file as destination")
	}
}

// Includes both guest streams, descriptor passing, validation and control
// reports. No VM boot or systemd startup is represented by this measurement.
func BenchmarkTextRelay64KiB(b *testing.B) {
	text := bytes.Repeat([]byte("x"), clipboard.MaxText)
	pair := func() (*net.UnixConn, *net.UnixConn) {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			b.Fatal(err)
		}
		var p [2]*net.UnixConn
		for i, fd := range fds {
			f := os.NewFile(uintptr(fd), "port")
			c, err := net.FileConn(f)
			f.Close()
			if err != nil {
				b.Fatal(err)
			}
			p[i] = c.(*net.UnixConn)
		}
		return p[0], p[1]
	}
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		source, from := pair()
		dst, to := pair()
		control, file, err := Pair()
		if err != nil {
			b.Fatal(err)
		}
		peerConn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			b.Fatal(err)
		}
		peer := peerConn.(*net.UnixConn)
		failures := make(chan error, 3)
		go func() {
			defer from.Close()
			var r clipboardv1.Request
			err := frame.Read(from, &r, clipboard.MaxFrame, nil)
			if err == nil {
				err = frame.Write(from, &clipboardv1.Response{Ok: true, Text: text}, clipboard.MaxFrame)
			}
			failures <- err
		}()
		go func() {
			defer to.Close()
			var r clipboardv1.Request
			err := frame.Read(to, &r, clipboard.MaxFrame, nil)
			if err == nil {
				err = frame.Write(to, &clipboardv1.Response{Ok: true}, clipboard.MaxFrame)
			}
			clear(r.Text)
			failures <- err
		}()
		go func() { failures <- Run(source, peer) }()
		if err := ReadReport(control, relayv1.Report_STATUS_CAPTURED); err != nil {
			b.Fatal(err)
		}
		if err := Deliver(control, dst); err != nil {
			b.Fatal(err)
		}
		if err := ReadReport(control, relayv1.Report_STATUS_DELIVERED); err != nil {
			b.Fatal(err)
		}
		control.Close()
		dst.Close()
		for range 3 {
			if err := <-failures; err != nil {
				b.Fatal(err)
			}
		}
	}
}

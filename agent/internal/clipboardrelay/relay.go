package clipboardrelay

import (
	"crypto/sha256"
	"errors"
	"net"
	"time"

	relayv1 "github.com/osixia/atoll/agent/internal/clipboardrelayproto/v1"
	clipboard "github.com/osixia/atoll/contracts/clipboard/text"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	clipboardv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/clipboard/v1"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	"github.com/osixia/atoll/contracts/weburl"
)

var errRefused = errors.New("clipboard operation refused")

// Run reads external bytes only inside the confined process. Capture,
// staging and delivery are finite. Losing the control channel closes the
// destination, revoking its offer even if osixia-atoll-agent dies.
func Run(source, control *net.UnixConn) error {
	return RunMode(source, control, "clipboard")
}

// Mode is fixed by osixia-atoll-agent at process creation, never by the guest.
func RunMode(source, control *net.UnixConn, mode string) error {
	defer source.Close()
	defer control.Close()
	err := run(source, control, mode)
	if err != nil {
		_ = control.SetWriteDeadline(time.Now().Add(time.Second))
		_ = Report(control, relayv1.Report_STATUS_FAILED)
	}
	return err
}
func run(source, control *net.UnixConn, mode string) error {
	if mode != "clipboard" && mode != "clipboard-url" && mode != "clipboard-inspect" {
		return errRefused
	}
	_ = source.SetDeadline(time.Now().Add(clipboard.Timeout))
	if err := frame.Write(source, &clipboardv1.Request{Action: clipboardv1.Request_ACTION_READ}, clipboard.MaxFrame); err != nil {
		return err
	}
	var contents clipboardv1.Response
	defer func() { clear(contents.Text) }()
	if err := frame.Read(source, &contents, clipboard.MaxFrame, nil); err != nil {
		return err
	}
	source.Close()
	if !contents.Ok {
		return errRefused
	}
	err := clipboard.Check(contents.Text)
	if err != nil {
		return err
	}
	// What the journal keeps (ARCHITECTURE.md 11.7): the size and SHA-256 of
	// a text, the host name alone of an address, nothing for an inspection.
	var size uint32
	var sum []byte
	var host string
	switch mode {
	case "clipboard":
		h := sha256.Sum256(contents.Text)
		size, sum = uint32(len(contents.Text)), h[:]
	case "clipboard-url":
		if host, err = weburl.Host(contents.Text); err != nil {
			return errRefused
		}
	default:
		if weburl.Check(contents.Text) != nil {
			return errRefused
		}
	}
	_ = control.SetWriteDeadline(time.Now().Add(clipboard.Timeout))
	if err := Captured(control, size, sum, host); err != nil {
		return err
	}
	if mode == "clipboard-inspect" {
		return nil
	}
	_ = control.SetReadDeadline(time.Now().Add(clipboard.Lifetime))
	dst, err := destination(control)
	if err != nil {
		return err
	}
	defer dst.Close()
	_ = dst.SetDeadline(time.Now().Add(clipboard.Timeout))
	if mode == "clipboard-url" {
		var hello filesv1.GuestMessage
		if frame.Read(dst, &hello, 64, nil) != nil || hello.GetHello().GetProtocolVersion() != files.ProtocolVersion {
			return errRefused
		}
		if frame.Write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Welcome{Welcome: &filesv1.Welcome{ProtocolVersion: files.ProtocolVersion}}}, 64) != nil {
			return errRefused
		}
		if frame.Write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_OpenUrl{OpenUrl: &filesv1.OpenURL{Url: contents.Text}}}, weburl.MaxBytes+64) != nil {
			return errRefused
		}
		clear(contents.Text)
		contents.Text = nil
		var result filesv1.GuestMessage
		if frame.Read(dst, &result, 64, nil) != nil || !result.GetResult().GetComplete() || result.GetResult().GetRenamed() != 0 {
			return errRefused
		}
		return Report(control, relayv1.Report_STATUS_DELIVERED)
	}
	if err := frame.Write(dst, &clipboardv1.Request{Action: clipboardv1.Request_ACTION_WRITE, Text: contents.Text}, clipboard.MaxFrame); err != nil {
		return err
	}
	clear(contents.Text)
	contents.Text = nil
	var response clipboardv1.Response
	defer func() { clear(response.Text) }()
	if err := frame.Read(dst, &response, clipboard.MaxFrame, nil); err != nil {
		return err
	}
	if !response.Ok || len(response.Text) != 0 {
		return errRefused
	}
	_ = control.SetWriteDeadline(time.Now().Add(clipboard.Timeout))
	if err := Report(control, relayv1.Report_STATUS_DELIVERED); err != nil {
		return err
	}
	// The source and contents are already gone. The connection is the lease.
	_ = control.SetReadDeadline(time.Now().Add(clipboard.Lifetime))
	var b [1]byte
	_, _ = control.Read(b[:])
	return nil
}

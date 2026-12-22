// Package clipboardrelay passes one text through already-authorized sockets.
// Its private control protocol contains only statuses, what the journal keeps
// of a capture (size and SHA-256 of a text, host name of an address), and one
// destination FD.
package clipboardrelay

import (
	"errors"
	"net"
	"os"
	"syscall"

	relayv1 "github.com/osixia/atoll/agent/internal/clipboardrelayproto/v1"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// MaxControl bounds a control packet: a report with a host name of
// weburl.MaxHostBytes, or a SHA-256 and a size.
const MaxControl = 320

// Pair is created by the agent before confinement, with CLOEXEC. Only the
// descriptor explicitly passed by systemd reaches the relay.
func Pair() (*net.UnixConn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fds[0]), "control")
	defer f.Close()
	peer := os.NewFile(uintptr(fds[1]), "relay-control")
	c, err := net.FileConn(f)
	if err != nil {
		peer.Close()
		return nil, nil, err
	}
	return c.(*net.UnixConn), peer, nil
}

// receive closes every unexpected descriptor, including those in truncated
// packets. No hostile packet can leak descriptors into the agent.
func receive(c *net.UnixConn, m proto.Message, wantFD bool) (*os.File, error) {
	data := make([]byte, MaxControl+1)
	oob := make([]byte, syscall.CmsgSpace(16*4))
	n, on, flags, _, err := c.ReadMsgUnix(data, oob)
	if err != nil {
		return nil, err
	}
	var fds []int
	messages, parseErr := syscall.ParseSocketControlMessage(oob[:on])
	for _, msg := range messages {
		if msg.Header.Level != syscall.SOL_SOCKET || msg.Header.Type != syscall.SCM_RIGHTS {
			parseErr = errors.New("unexpected control message")
			continue
		}
		rights, e := syscall.ParseUnixRights(&msg)
		if e != nil {
			parseErr = e
		}
		fds = append(fds, rights...)
	}
	keep := -1
	defer func() {
		for _, fd := range fds {
			if fd != keep {
				syscall.Close(fd)
			}
		}
	}()
	count := 0
	if wantFD {
		count = 1
	}
	if parseErr != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n == 0 || n > MaxControl || len(fds) != count {
		return nil, errors.New("invalid relay packet")
	}
	if err := strict.Unmarshal(data[:n], m); err != nil {
		return nil, err
	}
	if wantFD {
		keep = fds[0]
		syscall.CloseOnExec(keep)
		return os.NewFile(uintptr(keep), "destination"), nil
	}
	return nil, nil
}

func Report(c *net.UnixConn, status relayv1.Report_Status) error {
	return report(c, &relayv1.Report{Status: status})
}

// Captured reports a capture with what the journal keeps of it: the size
// and SHA-256 of a text, or the host name of an address, never both.
func Captured(c *net.UnixConn, size uint32, sum []byte, host string) error {
	return report(c, &relayv1.Report{Status: relayv1.Report_STATUS_CAPTURED, Size: size, Sha256: sum, Host: host})
}

func report(c *net.UnixConn, r *relayv1.Report) error {
	b, err := proto.Marshal(r)
	if err != nil {
		return err
	}
	n, on, err := c.WriteMsgUnix(b, nil, nil)
	if err != nil {
		return err
	}
	if n != len(b) || on != 0 {
		return errors.New("short relay report")
	}
	return nil
}
func ReadReport(c *net.UnixConn, want relayv1.Report_Status) error {
	_, err := ReadCaptured(c, want)
	return err
}

// ReadCaptured reads a report of the status wanted and gives it whole. Its
// size, SHA-256 and host come from a relay that read an islet: the caller
// checks them before any use.
func ReadCaptured(c *net.UnixConn, want relayv1.Report_Status) (*relayv1.Report, error) {
	var report relayv1.Report
	if _, err := receive(c, &report, false); err != nil {
		return nil, err
	}
	if report.Status != want {
		return nil, errors.New("relay did not complete operation")
	}
	return &report, nil
}
func Deliver(c *net.UnixConn, destination *net.UnixConn) error {
	f, err := destination.File()
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := proto.Marshal(&relayv1.Command{Deliver: true})
	if err != nil {
		return err
	}
	rights := syscall.UnixRights(int(f.Fd()))
	n, on, err := c.WriteMsgUnix(b, rights, nil)
	if err != nil {
		return err
	}
	if n != len(b) || on != len(rights) {
		return errors.New("short relay command")
	}
	return nil
}
func destination(c *net.UnixConn) (*net.UnixConn, error) {
	var command relayv1.Command
	f, err := receive(c, &command, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !command.Deliver {
		return nil, errors.New("unexpected relay command")
	}
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, errors.New("destination is not a Unix socket")
	}
	return u, nil
}

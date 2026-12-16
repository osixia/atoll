package transfer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// maxRequest bounds what a command sends: its paths, separated by NUL.
	maxRequest = 1 << 20
	maxPaths   = 4096
	pipeName   = `\\.\pipe\osixia-atoll-send`
	// pipeSDDL: SYSTEM, the guest agent, and the people of an open session
	// (interactive), never the network nor the services.
	pipeSDDL = "D:P(A;;GA;;;SY)(A;;GRGW;;;IU)"
)

// SocketPath is the named pipe of the guest agent.
func SocketPath() (string, error) { return pipeName, nil }

// Listen serves the requests of the send command until the end of the guest agent.
// Each one is handled with the rights of its client (pipeClient), one at a
// time; the request is bounded in size and in time.
func (m *Manager) Listen(ctx context.Context, path string) error {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		// One instance at a time, each the first of its name: it fails if
		// another process took the name in between. The send commands then
		// refuse that process (checkServer); the guest agent tries again later.
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			1, 4096, 4096, 0, sa)
		if err != nil {
			log.Printf("send pipe: %v", err)
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
			continue
		}
		if err := connect(ctx, h); err != nil {
			windows.CloseHandle(h)
			if ctx.Err() != nil {
				return nil
			}
			log.Printf("send pipe: %v", err)
			continue
		}
		m.servePipe(h)
	}
	return nil
}

// connect waits for a client, or the end of the guest agent.
func connect(ctx context.Context, h windows.Handle) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	o := &windows.Overlapped{HEvent: event}
	err = windows.ConnectNamedPipe(h, o)
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	stop := context.AfterFunc(ctx, func() { windows.CancelIoEx(h, o) })
	defer stop()
	var n uint32
	return windows.GetOverlappedResult(h, o, &n, true)
}

func (m *Manager) servePipe(h windows.Handle) {
	f := os.NewFile(uintptr(h), pipeName)
	defer f.Close()
	defer windows.DisconnectNamedPipe(h)
	_ = f.SetDeadline(time.Now().Add(time.Minute))
	// Each refusal is noted in the log of the service, the command having
	// no window to show more than a notification in everyday words.
	reply := func(err error) {
		if err != nil {
			log.Printf("send request refused: %v", err)
			fmt.Fprintf(f, "error %s: %v\n", errorCode(err), err)
		} else {
			fmt.Fprintln(f, "ok")
		}
		_ = windows.FlushFileBuffers(h)
	}
	var size uint32
	if err := binary.Read(f, binary.BigEndian, &size); err != nil {
		return
	}
	if size == 0 || size > maxRequest {
		reply(errors.New("request too long"))
		return
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(f, raw); err != nil {
		return
	}
	if bytes.Equal(raw, []byte{0}) {
		id, err := pipeClient(h)
		if err != nil {
			reply(err)
			return
		}
		id.Close()
		if m.sharing.Load() {
			reply(nil)
		} else {
			reply(ErrUnavailable)
		}
		return
	}
	paths, err := decodePaths(raw)
	if err != nil {
		reply(err)
		return
	}
	// Only once something was read may the guest agent take the rights of its client.
	id, err := pipeClient(h)
	if err != nil {
		reply(err)
		return
	}
	err = m.RequestAs(paths, id)
	if err == nil {
		log.Printf("send request: offered %d paths", len(paths))
	}
	reply(err)
}

// decodePaths checks the request: absolute paths in UTF-8, separated by NUL.
func decodePaths(raw []byte) ([]string, error) {
	var paths []string
	for _, p := range bytes.Split(raw, []byte{0}) {
		if len(p) == 0 {
			continue
		}
		s := string(p)
		if !utf8.ValidString(s) || !filepath.IsAbs(s) {
			return nil, errors.New("unexpected path")
		}
		paths = append(paths, s)
	}
	if len(paths) == 0 || len(paths) > maxPaths {
		return nil, fmt.Errorf("%d paths", len(paths))
	}
	return paths, nil
}

// Send is the command side: it gives the paths to the guest agent and returns its
// answer. The guest agent may use the rights of this command, only for this send.
func Send(paths []string) error {
	var b bytes.Buffer
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if strings.ContainsRune(abs, 0) {
			return errors.New("path with a NUL byte")
		}
		b.WriteString(abs)
		b.WriteByte(0)
	}
	if b.Len() > maxRequest {
		return errors.New("request too long")
	}
	return localSend(b.Bytes(), time.Minute)
}

func localSend(raw []byte, timeout time.Duration) error {
	name, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IMPERSONATION, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoService, err)
	}
	if err := checkServer(h); err != nil {
		windows.CloseHandle(h)
		return fmt.Errorf("%w: %w", ErrNoService, err)
	}
	f := os.NewFile(uintptr(h), pipeName)
	defer f.Close()
	_ = f.SetDeadline(time.Now().Add(timeout))
	if err := binary.Write(f, binary.BigEndian, uint32(len(raw))); err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(f, 4096)).ReadString('\n')
	if err != nil {
		return err
	}
	if line = strings.TrimSpace(line); line != "ok" {
		return replyError(line)
	}
	return nil
}

// checkServer gives the paths, and the rights to read them, only to the guest agent
// itself: a process of session 0, where the services run and where no program
// of the person can be started, a name taken first by a program of the
// session being refused. The session is asked of the pipe: a person may not
// open the process of the service, a SYSTEM one, to ask it of the process,
// which made every send fail as if the service did not answer.
func checkServer(h windows.Handle) error {
	var session uint32
	if r, _, err := getNamedPipeServerSessionId.Call(uintptr(h), uintptr(unsafe.Pointer(&session))); r == 0 {
		return err
	}
	if session != 0 {
		return errors.New("the send pipe is not the one of the Osixia Atoll service")
	}
	return nil
}

var getNamedPipeServerSessionId = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeServerSessionId")

// Windows menus are updated by the service in the user's security context.
func SendAvailable() bool { return localSend([]byte{0}, 150*time.Millisecond) == nil }

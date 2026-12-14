package updater

import (
	"context"
	"errors"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func Dial(ctx context.Context) (Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name, _ := windows.UTF16PtrFromString(Socket)
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return nil, err
	}
	var pid uint32
	if windows.GetNamedPipeServerProcessId(h, &pid) != nil {
		windows.CloseHandle(h)
		return nil, errRefused
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token) != nil {
		windows.CloseHandle(h)
		return nil, errRefused
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		windows.CloseHandle(h)
		return nil, errRefused
	}
	return os.NewFile(uintptr(h), Socket), nil
}

// Only SYSTEM can connect, and remote clients are rejected. The stable
// supervisor is the sole server and owns the pipe while its child restarts.
func ServeWindows(ctx context.Context, store *Store) error {
	return serveWindows(ctx, store, nil)
}
func serveWindows(ctx context.Context, store *Store, ready func()) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)")
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(Socket)
	for ctx.Err() == nil {
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, sa)
		if err != nil {
			return err
		}
		if ready != nil {
			ready()
			ready = nil
		}
		err = connectPipe(ctx, h)
		if err != nil {
			windows.CloseHandle(h)
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		f := os.NewFile(uintptr(h), Socket)
		_ = f.SetDeadline(time.Now().Add(60 * time.Second))
		store.Serve(f)
		_ = windows.DisconnectNamedPipe(h)
		f.Close()
	}
	return nil
}

func connectPipe(ctx context.Context, h windows.Handle) error {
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
func ServeSocket(context.Context) error { return errRefused }

package transfer

import (
	"errors"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32                   = windows.NewLazySystemDLL("advapi32.dll")
	impersonateNamedPipeClient = advapi32.NewProc("ImpersonateNamedPipeClient")
)

// ErrNoSession: nobody has a session open on the screen of this islet.
var ErrNoSession = errors.New("no open session")

// token is the person, as an impersonation token. Do impersonates it on a
// thread kept for fn: Windows ties the rights to the thread, not to the
// goroutine.
type token struct {
	mu sync.Mutex
	t  windows.Token
}

func (k *token) Do(fn func() error) error {
	runtime.LockOSThread()
	k.mu.Lock()
	err := windows.SetThreadToken(nil, k.t)
	k.mu.Unlock()
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer func() {
		// A thread that cannot come back to SYSTEM's rights is never given
		// to another goroutine: it ends with this one, still locked.
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
	}()
	return fn()
}

func (k *token) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.t != 0 {
		k.t.Close()
		k.t = 0
	}
}

// pipeClient is the person at the other end of the pipe of the send command,
// once a request has been read from it. Only a process of the open session,
// which allowed its rights to be used (impersonation level), is taken.
func pipeClient(pipe windows.Handle) (Identity, error) {
	runtime.LockOSThread()
	if r, _, err := impersonateNamedPipeClient.Call(uintptr(pipe)); r == 0 {
		runtime.UnlockOSThread()
		return nil, err
	}
	var t windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE|windows.TOKEN_DUPLICATE, true, &t)
	if windows.RevertToSelf() == nil {
		runtime.UnlockOSThread()
	} else {
		// Never left with the rights of the client: end the process.
		panic("cannot come back from the rights of the send command")
	}
	if err != nil {
		return nil, err
	}
	var level, session, n uint32
	if err := windows.GetTokenInformation(t, windows.TokenImpersonationLevel, (*byte)(unsafe.Pointer(&level)), 4, &n); err != nil || level < windows.SecurityImpersonation {
		t.Close()
		return nil, errors.New("the send command did not allow its rights")
	}
	if err := windows.GetTokenInformation(t, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4, &n); err != nil || session != windows.WTSGetActiveConsoleSessionId() {
		t.Close()
		return nil, errors.New("the send command is not in the open session")
	}
	return &token{t: t}, nil
}

// OpenSession is the person of the open session, and the folder of the files
// received inside the downloads of that person (ARCHITECTURE.md 11.7).
func OpenSession() (string, Identity, error) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return "", nil, ErrNoSession
	}
	var primary windows.Token
	if err := windows.WTSQueryUserToken(session, &primary); err != nil {
		return "", nil, ErrNoSession
	}
	defer primary.Close()
	downloads, err := primary.KnownFolderPath(windows.FOLDERID_Downloads, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", nil, err
	}
	var t windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &t); err != nil {
		return "", nil, err
	}
	return filepath.Join(downloads, InboxFolder), &token{t: t}, nil
}

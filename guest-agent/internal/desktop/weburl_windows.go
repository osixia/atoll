package desktop

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/osixia/atoll/contracts/weburl"
	"golang.org/x/sys/windows"
)

// OpenWebURL runs a fixed helper in the person's session, never a browser
// under SYSTEM. The helper uses ShellExecuteW with a checked http(s) URL.
func OpenWebURL(ctx context.Context, b []byte) error {
	if err := weburl.Check(b); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return errors.New("no open session")
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return err
	}
	defer token.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	application, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	line, err := windows.UTF16PtrFromString(syscall.EscapeArg(exe) + " --open-web-url " + syscall.EscapeArg(string(b)))
	if err != nil {
		return err
	}
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	startup := windows.StartupInfo{Desktop: desk}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	var process windows.ProcessInformation
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	if err := windows.CreateProcessAsUser(token, application, line, nil, nil, false, windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW, env, nil, &startup, &process); err != nil {
		return err
	}
	defer windows.CloseHandle(process.Thread)
	defer windows.CloseHandle(process.Process)
	// Only the short-lived helper is waited for, never the browser.
	event, err := windows.WaitForSingleObject(process.Process, 2000)
	if err != nil || event != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(process.Process, 1)
		return errors.New("no answer from the session")
	}
	var code uint32
	if windows.GetExitCodeProcess(process.Process, &code) != nil || code != 0 {
		return errors.New("could not request browser opening")
	}
	return nil
}

// OpenWebURLInSession is only called by the helper, with the user's rights.
func OpenWebURLInSession(b []byte) error {
	if err := weburl.Check(b); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil {
		defer windows.CoUninitialize()
	}
	verb, _ := windows.UTF16PtrFromString("open")
	address, _ := windows.UTF16PtrFromString(string(b))
	open := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteW")
	r, _, _ := open.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(address)), 0, 0, 1)
	if r <= 32 {
		return errors.New("could not request browser opening")
	}
	return nil
}

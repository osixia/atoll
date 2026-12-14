package screens

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	activeConsoleSession    = kernel32.NewProc("WTSGetActiveConsoleSessionId")
	terminateProcess        = kernel32.NewProc("TerminateProcess")
	wtsapi32                = syscall.NewLazyDLL("wtsapi32.dll")
	queryUserToken          = wtsapi32.NewProc("WTSQueryUserToken")
	user32                  = syscall.NewLazyDLL("user32.dll")
	displayConfigBufferSize = user32.NewProc("GetDisplayConfigBufferSizes")
	setDisplayConfig        = user32.NewProc("SetDisplayConfig")
)

const (
	noSession         = 0xFFFFFFFF
	createNoWindow    = 0x08000000
	waitObject0       = 0
	helperTimeoutMs   = 15000
	qdcOnlyActive     = 0x2
	sdcTopologyExtend = 0x4
	sdcApply          = 0x80
)

// ensureScreens runs in the service, as SYSTEM, where Windows does not let the
// screens of a session change: it starts this program in the open session, with
// the rights of the person, on its desktop. The path and the arguments are its
// own: nothing comes from the session, and its folder is for administrators only.
func ensureScreens(count int) error {
	session, _, _ := activeConsoleSession.Call()
	if uint32(session) == noSession {
		return errNoSession
	}
	var token syscall.Token
	if ok, _, _ := queryUserToken.Call(session, uintptr(unsafe.Pointer(&token))); ok == 0 {
		return errNoSession
	}
	defer token.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	line, err := syscall.UTF16PtrFromString(syscall.EscapeArg(exe) + " --extend-screens " + strconv.Itoa(count))
	if err != nil {
		return err
	}
	desktop, err := syscall.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return err
	}
	application, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	startup := &syscall.StartupInfo{Desktop: desktop}
	startup.Cb = uint32(unsafe.Sizeof(*startup))
	var process syscall.ProcessInformation
	if err := syscall.CreateProcessAsUser(token, application, line, nil, nil, false, createNoWindow, nil, nil, startup, &process); err != nil {
		return fmt.Errorf("starting in the session: %w", err)
	}
	defer syscall.CloseHandle(process.Thread)
	defer syscall.CloseHandle(process.Process)
	if event, err := syscall.WaitForSingleObject(process.Process, helperTimeoutMs); err != nil || event != waitObject0 {
		terminateProcess.Call(uintptr(process.Process), 1)
		return errors.New("no answer from the session")
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(process.Process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("the session could not turn them on (%d)", code)
	}
	return nil
}

func activeScreens() (int, error) {
	var paths, modes uint32
	if r, _, _ := displayConfigBufferSize.Call(qdcOnlyActive, uintptr(unsafe.Pointer(&paths)), uintptr(unsafe.Pointer(&modes))); r != 0 {
		return 0, syscall.Errno(r)
	}
	return int(paths), nil
}

// Extend runs in the session: when fewer than count screens are on, it extends
// the desktop onto those connected, then the SPICE agent sizes and places them.
func Extend(count int) error {
	active, err := activeScreens()
	if err != nil {
		return err
	}
	if active >= count {
		return nil
	}
	if r, _, _ := setDisplayConfig.Call(0, 0, 0, 0, sdcTopologyExtend|sdcApply); r != 0 {
		return syscall.Errno(r)
	}
	if active, err = activeScreens(); err != nil {
		return err
	}
	if active < count {
		return fmt.Errorf("%d screens on", active)
	}
	return nil
}

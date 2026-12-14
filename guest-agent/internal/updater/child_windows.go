package updater

import (
	"context"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

type guestAgentChild struct {
	done <-chan error
	kill func()
}

// Retain a handle to an orphaned SYSTEM child after supervisor failure.
// Checking image and account while retaining the handle avoids PID reuse.
func adoptGuestAgent(ctx context.Context, s *Store) *guestAgentChild {
	b, err := readBounded(filepath.Join(s.Base, "child.pid"), 16)
	if err != nil {
		return nil
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil || pid == 0 {
		return nil
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return nil
	}
	valid := false
	defer func() {
		if !valid {
			windows.CloseHandle(h)
		}
	}()
	var exit uint32
	if windows.GetExitCodeProcess(h, &exit) != nil || exit != 259 {
		return nil
	} // STILL_ACTIVE
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil || !strings.EqualFold(filepath.Clean(windows.UTF16ToString(buf[:n])), filepath.Clean(s.Path())) {
		return nil
	}
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return nil
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return nil
	}
	valid = true
	var mu sync.Mutex
	live := true
	kill := func() {
		mu.Lock()
		defer mu.Unlock()
		if live {
			_ = windows.TerminateProcess(h, 1)
		}
	}
	stop := context.AfterFunc(ctx, kill)
	done := make(chan error, 1)
	go func() {
		_, err := windows.WaitForSingleObject(h, windows.INFINITE)
		stop()
		mu.Lock()
		live = false
		windows.CloseHandle(h)
		mu.Unlock()
		done <- err
	}()
	return &guestAgentChild{done: done, kill: kill}
}

func startGuestAgent(ctx context.Context, s *Store) (*guestAgentChild, error) {
	if child := adoptGuestAgent(ctx, s); child != nil {
		return child, nil
	}
	if err := s.Activate(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, s.Path())
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := atomicWrite(filepath.Join(s.Base, "child.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0644); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return &guestAgentChild{done: done, kill: func() { _ = cmd.Process.Kill() }}, nil
}

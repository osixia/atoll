package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/diskerase"
)

// shownFor is how long a success stays on the screen before the computer
// turns off; a failure waits for Enter, for a computer found off never to
// pass for one erased.
const shownFor = 10 * time.Minute

// last is the end of the computer, as process 1: it never returns, the
// kernel stopping on an error when process 1 ends.
func last() {
	ending{watchdogs: watchdogs{sys: "/sys", dev: "/dev", log: logKernel}, screen: openScreen, erase: erase,
		firmware: diskerase.PPIDir, log: logKernel, reboot: func(cmd int) { _ = unix.Reboot(cmd) }}.run()
}

// ending is what last does it with.
type ending struct {
	watchdogs watchdogs
	screen    func() *screen
	erase     func(*screen) result
	// firmware is where it is asked to clear the TPM.
	firmware string
	log      func(error)
	reboot   func(cmd int)
}

func (e ending) run() {
	// First, and until the computer is off, the screens that wait included.
	e.watchdogs.feed()
	screen := e.screen()
	r := e.erase(screen)
	if err := r.askFirmware(e.firmware); err != nil {
		e.log(err)
	}
	for _, err := range []error{r.disk, r.chip} {
		if err != nil {
			e.log(err)
		}
	}
	text, most := r.outcome()
	screen.show(text)
	screen.wait(most)
	unix.Sync()
	if r.asked != nil && r.asked.Restart {
		e.reboot(unix.LINUX_REBOOT_CMD_RESTART)
	}
	for {
		e.reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
		time.Sleep(time.Minute)
	}
}

// result is how the erasing went.
type result struct {
	// disk and chip are what failed on the disk and on the TPM.
	disk, chip error
	// cleared: nothing of this computer is left in the TPM.
	cleared bool
	// asked is what the firmware is to do to the TPM, nil for nothing.
	asked *diskerase.Asked
}

// askFirmware asks the firmware, by the interface in dir, for what the
// system could not clear itself; only once the whole disk is erased, when
// there is nothing left to start again.
func (r *result) askFirmware(dir string) error {
	if r.disk != nil || r.cleared {
		return nil
	}
	asked, err := diskerase.AskClear(dir)
	if err != nil {
		return err
	}
	r.asked = &asked
	return nil
}

// outcome is what is said of it, and how long, zero without limit.
func (r *result) outcome() (string, time.Duration) {
	switch {
	case r.disk != nil:
		return textFailed, 0
	case r.asked != nil && !r.asked.Restart:
		return textAsked + textAskedOff, shownFor
	case r.asked != nil && r.asked.Confirm:
		// A firmware may give up its question, and the request with it, when
		// nobody answers: the restart waits for someone.
		return textAsked + textAskedRestart, 0
	case r.asked != nil:
		return textAsked + textAskedRestart, shownFor
	case r.chip != nil:
		return textChip, 0
	}
	return textDone, shownFor
}

func erase(screen *screen) (r result) {
	defer func() {
		if p := recover(); p != nil {
			r.disk = fmt.Errorf("panic: %v: %s", p, debug.Stack())
		}
	}()
	b, err := os.ReadFile("/" + exitPlan)
	if err != nil {
		return result{disk: err}
	}
	p, err := diskerase.Decode(b)
	if err != nil {
		return result{disk: err}
	}
	screen.show(textStart)
	unmountOld()
	path, err := diskerase.Host.Find(p)
	if err != nil {
		return result{disk: err}
	}
	d, err := diskerase.OpenDevice(path)
	if err != nil {
		return result{disk: err}
	}
	pace := newPace(p.Long(), time.Now)
	r.disk = diskerase.Run(p, d, func() { r.cleared, r.chip = clearChip("/dev/tpmrm0") }, func(done, total int64) {
		if text, ok := pace.step(done, total); ok {
			screen.show(text)
		}
	})
	return r
}

// clearChip clears the TPM (diskerase.ClearTPM); a computer without one has
// nothing there.
func clearChip(path string) (cleared bool, err error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	t, err := linuxtpm.Open(path)
	if err != nil {
		return false, err
	}
	defer t.Close()
	return diskerase.ClearTPM(t)
}

// unmountOld unmounts what systemd left of the system, the last mounted
// first. What stays is made read-only: the disk is written under it.
func unmountOld() {
	for range 10 {
		mounts := oldMounts()
		if len(mounts) == 0 {
			return
		}
		moved := false
		for _, m := range mounts {
			moved = unix.Unmount(m, 0) == nil || moved
		}
		if !moved {
			time.Sleep(200 * time.Millisecond)
		}
	}
	for _, m := range oldMounts() {
		_ = unix.Mount("", m, "", unix.MS_REMOUNT|unix.MS_RDONLY, "")
		_ = unix.Unmount(m, unix.MNT_DETACH)
	}
}

func oldMounts() []string {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	return mountsUnder(string(b), "/oldroot")
}

// mountsUnder gives the mounts at dir and under it, the last first.
func mountsUnder(info, dir string) []string {
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var out []string
	for line := range strings.Lines(info) {
		if f := strings.Fields(line); len(f) > 4 && (f[4] == dir || strings.HasPrefix(f[4], dir+"/")) {
			out = append(out, unescape.Replace(f[4]))
		}
	}
	slices.Reverse(out)
	return out
}

// screen is the text screen of the computer: nothing else is left to show.
type screen struct {
	tty  *os.File
	last string
}

// Of linux/kd.h and linux/vt.h.
const (
	kdSetMode  = 0x4B3A
	kdText     = 0
	vtSetMode  = 0x5602
	vtActivate = 0x5606
)

func openScreen() *screen {
	// The messages of the kernel would write over it.
	_, _ = unix.Klogctl(unix.SYSLOG_ACTION_CONSOLE_OFF, nil)
	f, err := os.OpenFile("/dev/tty1", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		if f, err = os.OpenFile("/dev/console", os.O_RDWR|unix.O_NOCTTY, 0); err != nil {
			return &screen{}
		}
		return &screen{tty: f}
	}
	fd := int(f.Fd())
	// The compositor left the terminal in graphics and to itself.
	_ = unix.IoctlSetInt(fd, kdSetMode, kdText)
	var auto [8]byte // struct vt_mode, VT_AUTO
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), vtSetMode, uintptr(unsafe.Pointer(&auto)))
	_ = unix.IoctlSetInt(fd, vtActivate, 1)
	return &screen{tty: f}
}

func (s *screen) show(text string) {
	if text == s.last || s.tty == nil {
		return
	}
	s.last = text
	// \033%G: UTF-8, whatever the reset leaves.
	_, _ = s.tty.WriteString("\033c\033%G\033[?25l\033[2J\033[H\n\n" + strings.ReplaceAll(text, "\n", "\r\n"))
}

// logKernel writes a failure in the messages of the kernel, for whoever
// looks at the computer; the screen says it in words.
func logKernel(err error) {
	if f, e := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0); e == nil {
		_, _ = fmt.Fprintf(f, "<3>osixia-atoll-erase: %.800s\n", strings.ReplaceAll(err.Error(), "\n", "; "))
		f.Close()
	}
}

// wait returns once Enter is pressed, or after most when it is not zero.
func (s *screen) wait(most time.Duration) {
	pressed := make(chan struct{})
	if s.tty != nil {
		_ = unix.IoctlSetInt(int(s.tty.Fd()), unix.TCFLSH, unix.TCIFLUSH)
		go func() {
			b := make([]byte, 64)
			for {
				n, err := s.tty.Read(b)
				if err != nil {
					return
				}
				if slices.Contains(b[:n], '\n') || slices.Contains(b[:n], '\r') {
					close(pressed)
					return
				}
			}
		}()
	}
	if most == 0 {
		// A timer all the same: without one, and nothing to read, the
		// runtime would see a deadlock and end process 1.
		most = 10 * 365 * 24 * time.Hour
	}
	select {
	case <-pressed:
	case <-time.After(most):
	}
}

package main

import (
	"context"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/vminit"
)

// The programs of the disk of the VM.
const (
	seatd   = "/usr/sbin/seatd"
	cage    = "/usr/bin/cage"
	dbus    = "/usr/bin/dbus-daemon"
	firefox = "/usr/lib/firefox-esr/firefox-esr"
)

const (
	seatSocket = "/run/seatd.sock"
	busAddress = "unix:path=" + runtimeDir + "/bus"
	// browserID is the account of the browser, which the disk names browser
	// (scripts/build-portalvm.sh).
	browserID = "64001"
	// blankPage is what the browser shows until an opening has a page.
	// Before about:blank, it puts the keyboard in its address bar, hidden in
	// a kiosk, and leaves it there once the page opens.
	blankPage = "data:text/html,"
)

// browserEnv is the environment of what runs under the account of the
// browser: in French, drawn by the processor on the 2D screen, the pointer
// in the image. The disk has no Xwayland: cage is told a path that it never
// starts, or it would not start itself.
var browserEnv = []string{
	"PATH=/usr/bin:/usr/sbin", "HOME=" + homeDir, "USER=browser", "LOGNAME=browser",
	"LANG=fr_FR.UTF-8", "TZ=Europe/Paris",
	"XDG_RUNTIME_DIR=" + runtimeDir, "DBUS_SESSION_BUS_ADDRESS=" + busAddress,
	"LIBSEAT_BACKEND=seatd", "SEATD_SOCK=" + seatSocket,
	"WLR_RENDERER=pixman", "WLR_NO_HARDWARE_CURSORS=1", "WLR_XWAYLAND=/nonexistent",
	"XKB_DEFAULT_LAYOUT=fr", "MOZ_ENABLE_WAYLAND=1", "MOZ_CRASHREPORTER_DISABLE=1",
}

// session is the browser of the VM, in its kiosk.
type session struct {
	profile string
	opened  context.CancelFunc
	mu      sync.Mutex
	// page is that of the last opening, empty before the first one that has
	// one.
	page string
}

// start runs, for the life of the VM, what opens the screen and the inputs
// for cage (seatd, as root), the bus by which an opening reaches the
// browser that runs, and the browser.
func (s *session) start() {
	seat := exec.Command(seatd, "-u", "browser", "-l", "error")
	// The VM has one seat, and no text console to share it with.
	seat.Env = []string{"SEATD_VTBOUND=0"}
	go keep(func() *exec.Cmd { return again(seat) })
	bus := asBrowser(dbus, "--session", "--nofork", "--nopidfile", "--nosyslog", "--address="+busAddress)
	go keep(func() *exec.Cmd { return again(bus) })
	waitFile(seatSocket, 10*time.Second)
	waitFile(runtimeDir+"/bus", 10*time.Second)
	if err := learnLanguage(); err != nil {
		log.Printf("language of the browser: %v", err)
	}
	go keep(s.browser)
}

// learnLanguage runs the browser once without a screen: it finds its French
// as it starts on a new profile, too late for its own words, which are in
// English until it starts again.
func learnLanguage() error {
	ctx, cancel := context.WithTimeout(context.Background(), learnWait)
	defer cancel()
	picture := homeDir + "/first.png"
	base := asBrowser(firefox, "--headless", "--screenshot", picture, blankPage)
	cmd := exec.CommandContext(ctx, base.Path, base.Args[1:]...)
	cmd.Env, cmd.Dir, cmd.SysProcAttr = base.Env, base.Dir, base.SysProcAttr
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
	err := cmd.Run()
	_ = os.Remove(picture)
	return err
}

// browser is the browser in its kiosk, on the page of the opening: one that
// stops comes back where it was. A portal is shown alone; the browser of
// creation has its address bar.
func (s *session) browser() *exec.Cmd {
	s.mu.Lock()
	page := s.page
	s.mu.Unlock()
	if page == "" {
		page = blankPage
	} else {
		log.Print("page given to the browser")
	}
	if s.profile == profileCreation {
		return asBrowser(cage, "--", firefox, page)
	}
	return asBrowser(cage, "--", firefox, "--kiosk", page)
}

// asBrowser is a command under the account of the browser, without any right.
func asBrowser(path string, args ...string) *exec.Cmd {
	cmd := exec.Command(path, args...)
	cmd.Env, cmd.Dir = browserEnv, homeDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: vminit.WorkerUID, Gid: vminit.WorkerUID, Groups: []uint32{}}}
	return cmd
}

// again is c, to run once more.
func again(c *exec.Cmd) *exec.Cmd {
	cmd := exec.Command(c.Path, c.Args[1:]...)
	cmd.Env, cmd.Dir, cmd.SysProcAttr = c.Env, c.Dir, c.SysProcAttr
	return cmd
}

// keep runs a program for the life of the VM, again a second after it stops,
// with what it left behind.
func keep(command func() *exec.Cmd) {
	for ; ; time.Sleep(time.Second) {
		cmd := command()
		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		cmd.SysProcAttr.Setpgid = true
		cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
		err := cmd.Start()
		if err == nil {
			err = cmd.Wait()
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		log.Printf("%s stopped: %v", cmd.Path, err)
	}
}

func waitFile(path string, wait time.Duration) {
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	log.Printf("%s did not appear", path)
}

// learnWait bounds the first start of the browser, without a screen.
const learnWait = 30 * time.Second

// openTry bounds one request to the browser, openWait all those of an
// opening.
const (
	openTry  = 15 * time.Second
	openWait = 5 * time.Minute
)

// open has the browser that runs open page, again until it answers, or
// until another opening.
func (s *session) open(page string) {
	s.mu.Lock()
	s.page = page
	s.mu.Unlock()
	if s.opened != nil {
		s.opened()
	}
	ctx, cancel := context.WithTimeout(context.Background(), openWait)
	s.opened = cancel
	go func() {
		defer cancel()
		for ctx.Err() == nil {
			if browserRuns("/proc") {
				try, stop := context.WithTimeout(ctx, openTry)
				err := openPage(try, page)
				stop()
				if err == nil {
					log.Print("page given to the browser")
					return
				}
				log.Printf("page not opened: %v", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
}

func openPage(ctx context.Context, page string) error {
	base := asBrowser(firefox, page)
	cmd := exec.CommandContext(ctx, base.Path, base.Args[1:]...)
	cmd.Env, cmd.Dir, cmd.SysProcAttr = append(base.Env, "WAYLAND_DISPLAY="+wayland()), base.Dir, base.SysProcAttr
	cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
	return cmd.Run()
}

// wayland is the display of cage, the last one it made.
func wayland() string {
	for i := 9; i > 0; i-- {
		name := "wayland-" + strconv.Itoa(i)
		if _, err := os.Stat(runtimeDir + "/" + name); err == nil {
			return name
		}
	}
	return "wayland-0"
}

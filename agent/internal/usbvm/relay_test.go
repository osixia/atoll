package usbvm

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Attach gives busID to environment as if its QEMU ran as the account of the
// test, which stands for the identity of that islet.
func (m *Manager) Attach(busID, environment string) error {
	return m.AttachToUID(refOf(m, busID), environment, m.sessionUID())
}

func TestRelaySockets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "usb")
	m := &Manager{Passes: allPass, Config: Config{Sockets: dir, UID: os.Getuid()}}
	// The test process stands for the QEMU of the VMs that run.
	running := map[string]bool{"osixia-atoll-debian": true}
	var mu sync.Mutex
	m.runs = func(pid int, domain string) bool {
		mu.Lock()
		defer mu.Unlock()
		return pid == os.Getpid() && running[domain]
	}
	run := func(domain string, on bool) { mu.Lock(); running[domain] = on; mu.Unlock() }
	if err := m.Attach("1-2", "debian"); err == nil {
		t.Fatal("a device the VM does not hold is attached")
	}
	m.set(true, []*usbvmv1.Device{key()})
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatalf("attached twice: %v", err)
	}
	if err := m.Attach("1-2", "ubuntu"); err == nil {
		t.Fatal("a device of debian is given to ubuntu")
	}
	run("osixia-atoll-ubuntu", true)
	if err := m.Attach("1-2", "ubuntu"); err == nil {
		t.Fatal("a device of debian is given to a running ubuntu")
	}
	if got := m.Agent().Devices[0].Environment; got != "debian" {
		t.Fatalf("holder %q", got)
	}
	socket := filepath.Join(dir, "1-2.sock")
	info, err := os.Stat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		t.Fatalf("socket %v: %v", info, err)
	}

	// Without a VM to relay to, QEMU is hung up on, and may come again.
	for range 2 {
		c, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || os.IsTimeout(err) {
			t.Fatalf("read %d: %v", n, err)
		}
		c.Close()
	}

	// Unplugged from the VM, the device leaves its environment; while the VM
	// starts again, it keeps its socket.
	m.set(false, nil)
	if _, err := net.Dial("unix", socket); err != nil {
		t.Fatalf("socket closed while the VM starts again: %v", err)
	}
	// Its first inventories may not list it yet: only once they settled.
	now := time.Now()
	m.now = func() time.Time { return now }
	m.set(true, nil)
	if _, err := net.Dial("unix", socket); err != nil {
		t.Fatalf("socket closed before the VM saw its devices: %v", err)
	}
	now = now.Add(bootLimit)
	m.set(true, nil)
	if _, err := net.Dial("unix", socket); err == nil {
		t.Fatal("socket of an unplugged device still open")
	}

	m.set(true, []*usbvmv1.Device{key()})
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	m.Detach("1-2")
	if _, err := net.Dial("unix", socket); err == nil {
		t.Fatal("socket still open after Detach")
	}

	// The VM of its environment stops: the device comes back, free for another.
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	run("osixia-atoll-debian", false)
	if got := m.Agent().Devices[0].Environment; got != "" {
		t.Fatalf("holder %q after its VM stopped", got)
	}
	if _, err := net.Dial("unix", socket); err == nil {
		t.Fatal("socket still open after its VM stopped")
	}
	if err := m.Attach("1-2", "debian"); err == nil {
		t.Fatal("a device is given to an environment that does not run")
	}
	if err := m.Attach("1-2", "ubuntu"); err != nil {
		t.Fatal(err)
	}
}

func TestHostAudioCannotBypassCapturePermissions(t *testing.T) {
	for name, device := range map[string]*usbvmv1.Device{
		"headset":              {BusId: "1-2", Playback: true, Capture: true},
		"speaker":              {BusId: "1-2", Playback: true},
		"microphone":           {BusId: "1-2", Capture: true},
		"class before PCM":     {BusId: "1-2", DeviceClass: 1},
		"composite before PCM": {BusId: "1-2", Interfaces: []*usbvmv1.Interface{{Class: 3}, {Class: 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid(), Sockets: t.TempDir()}}
			m.devices = []*usbvmv1.Device{device}
			if err := m.Attach("1-2", "debian"); err == nil || !strings.Contains(err.Error(), "audio") {
				t.Fatalf("audio device not refused by the agent: %v", err)
			}
			if len(m.relays) != 0 {
				t.Fatal("audio relay created")
			}
		})
	}
	// Camera microphones retain their explicitly documented attribution.
	if hostAudio(&usbvmv1.Device{Capture: true, Interfaces: []*usbvmv1.Interface{{Class: 1}, {Class: 0x0e}}}) {
		t.Fatal("camera microphone treated as the host microphone")
	}
}

func TestRelayRevokedWhenAudioFunctionAppears(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid(), Sockets: dir}, runs: func(int, string) bool { return true }}
	m.set(true, []*usbvmv1.Device{key()})
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	d := key()
	d.Interfaces = append(d.Interfaces, &usbvmv1.Interface{Class: 1})
	m.set(true, []*usbvmv1.Device{d})
	if len(m.relays) != 0 {
		t.Fatal("relay survives an audio function")
	}
	if _, err := os.Stat(filepath.Join(dir, "1-2.sock")); !os.IsNotExist(err) {
		t.Fatalf("audio relay still accessible: %v", err)
	}
}

// Only the QEMU of the VM of the environment, in the session, may receive
// the device.
func TestFromQEMU(t *testing.T) {
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid()}}
	running := true
	m.runs = func(pid int, domain string) bool {
		return running && pid == os.Getpid() && domain == "osixia-atoll-debian"
	}
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer := func() net.Conn {
		c, err := net.Dial("unix", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		s, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	if err := m.fromQEMU(peer(), "debian", m.Config.UID); err != nil {
		t.Errorf("QEMU of the VM refused: %v", err)
	}
	if err := m.fromQEMU(peer(), "ubuntu", m.Config.UID); err == nil {
		t.Error("accepted for another environment")
	}
	running = false
	if err := m.fromQEMU(peer(), "debian", m.Config.UID); err == nil {
		t.Error("accepted a process that does not run the VM")
	}
	m.Config.UID = os.Getuid() + 1
	running = true
	if err := m.fromQEMU(peer(), "debian", m.Config.UID); err == nil {
		t.Error("accepted another account")
	}
}

func TestRuns(t *testing.T) {
	// A shell bearing the arguments of QEMU; the second command keeps it from
	// replacing itself with sleep.
	cmd := exec.Command("sh", "-c", "sleep 10; true", "-name", "guest=osixia-atoll-debian,debug-threads=on")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	// Its command line appears once exec is done.
	for start := time.Now(); time.Since(start) < 2*time.Second; time.Sleep(10 * time.Millisecond) {
		if b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "cmdline")); len(b) > 0 {
			break
		}
	}
	if !runs(cmd.Process.Pid, "osixia-atoll-debian") {
		t.Error("the VM of its command line is not recognised")
	}
	if runs(cmd.Process.Pid, "osixia-atoll-ubuntu") || runs(os.Getpid(), "osixia-atoll-debian") {
		t.Error("another VM or process is recognised")
	}
}

// The lock that begins while QEMU is looked for, after the first check,
// leaves the device in the USB VM: no relay, no socket (ARCHITECTURE.md
// 11.1.3).
func TestAttachRefusedWhenLockedMeanwhile(t *testing.T) {
	dir := t.TempDir()
	var locked atomic.Bool
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid(), Sockets: dir}, IsletsLocked: locked.Load}
	// Looking for the QEMU of the islet is where the lock comes.
	m.runs = func(pid int, domain string) bool {
		if pid != os.Getpid() {
			return false
		}
		locked.Store(true)
		return true
	}
	m.set(true, []*usbvmv1.Device{key()})
	if err := m.Attach("1-2", "debian"); err == nil {
		t.Fatal("a device is given once the lock began")
	}
	if len(m.relays) != 0 {
		t.Fatal("relay created during the lock")
	}
	if _, err := os.Stat(filepath.Join(dir, "1-2.sock")); !os.IsNotExist(err) {
		t.Fatalf("socket opened during the lock: %v", err)
	}
	// Unlocked, the same request passes.
	m.runs = func(pid int, _ string) bool { return pid == os.Getpid() }
	locked.Store(false)
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	m.Detach("1-2")
}

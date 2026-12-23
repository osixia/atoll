package usbvm

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestQEMUHintAlwaysChecksCurrentOwnerAndIdentity(t *testing.T) {
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid()}}
	domain, calls := "osixia-atoll-debian", 0
	m.runs = func(pid int, expected string) bool {
		calls++
		return pid == os.Getpid() && expected == domain
	}
	if err := m.qemu("debian", m.Config.UID); err != nil || m.qemuPIDs["debian"] != os.Getpid() {
		t.Fatalf("initial lookup: %v, hint %v", err, m.qemuPIDs)
	}
	calls = 0
	if err := m.qemu("debian", m.Config.UID); err != nil || calls != 1 {
		t.Fatalf("warm lookup must still validate once: %v, %d checks", err, calls)
	}
	// The same process now represents a different domain: the hint is stale.
	domain = "osixia-atoll-ubuntu"
	if m.qemu("debian", m.Config.UID) == nil || m.qemuPIDs["debian"] != 0 {
		t.Fatal("changed identity reused an old success")
	}
	if err := m.qemu("ubuntu", m.Config.UID); err != nil {
		t.Fatal(err)
	}
	// Matching command text from another account must not be accepted.
	m.Config.UID++
	if m.qemu("ubuntu", m.Config.UID) == nil || m.qemuPIDs["ubuntu"] != 0 {
		t.Fatal("changed owner reused an old success")
	}
}

// A shell blocked on its input stands for a domain. No VM, USB or network
// is touched; runs reads its actual command line, just as in production.
func domainProcess(t testing.TB, domain string) int {
	t.Helper()
	cmd := exec.Command("bash", "-c", "read -r atoll_test_line", "-name", "guest="+domain)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		input.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd.Process.Pid
}

func TestQEMUHintFallsBackAfterExit(t *testing.T) {
	id := "process-test-" + strconv.Itoa(os.Getpid())
	pid := domainProcess(t, "osixia-atoll-"+id)
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid()}, qemuPIDs: map[string]int{id: 1 << 30}}
	if err := m.qemu(id, m.Config.UID); err != nil || m.qemuPIDs[id] != pid {
		t.Fatalf("did not find the new process: %v, hint %v", err, m.qemuPIDs)
	}
	if err := m.qemu(id+"-other", m.Config.UID); err == nil {
		t.Fatal("another domain reused Debian's process")
	}
}

func TestAgentSharesCheckButRevokesEveryDevice(t *testing.T) {
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid(), Sockets: t.TempDir()}}
	alive, calls := true, 0
	m.runs = func(pid int, domain string) bool {
		calls++
		return alive && pid == os.Getpid() && domain == "osixia-atoll-debian"
	}
	m.set(true, agentDevices())
	for _, bus := range []string{"1-1", "1-2"} {
		if err := m.Attach(bus, "debian"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(m.detachAll)
	calls = 0
	snapshot := m.Agent()
	if calls != 1 || snapshot.Devices[0].Environment != "debian" || snapshot.Devices[1].Environment != "debian" {
		t.Fatalf("shared fresh validation: %d checks, %v", calls, snapshot)
	}
	alive = false
	snapshot = m.Agent()
	for i, bus := range []string{"1-1", "1-2"} {
		if snapshot.Devices[i].Environment != "" {
			t.Fatal("device stayed attributed after the process disappeared")
		}
		if conn, err := net.Dial("unix", filepath.Join(m.Config.Sockets, bus+".sock")); err == nil {
			conn.Close()
			t.Fatal("relay stayed open after revocation")
		}
	}
}

func BenchmarkAgentInventoryTwoDevicesRealIdentity(b *testing.B) {
	id := "cpu-bench-" + strconv.Itoa(os.Getpid())
	pid := domainProcess(b, "osixia-atoll-"+id)
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid()}, connected: true, devices: agentDevices(),
		relays: map[string]*relay{"1-1": {environment: id, uid: os.Getuid()}, "1-2": {environment: id, uid: os.Getuid()}}}
	// Exclude initial discovery, which still scans /proc after a restart.
	if s := m.Agent(); s.Devices[0].Environment != id {
		b.Fatal("domain process was not found", pid)
	}
	cpu := func() int64 {
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			b.Fatal(err)
		}
		return usage.Utime.Nano() + usage.Stime.Nano()
	}
	b.ResetTimer()
	before := cpu()
	for range b.N {
		s := m.Agent()
		if s.Devices[0].Environment != id || s.Devices[1].Environment != id {
			b.Fatal("assignment lost")
		}
	}
	used := cpu() - before
	b.StopTimer()
	b.ReportMetric(float64(used)/float64(b.N), "cpu-ns/op")
}

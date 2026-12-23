package usbvm

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func agentDevices() []*usbvmv1.Device {
	var devices []*usbvmv1.Device
	for i := 0; i < 4; i++ {
		d := key()
		d.BusId = fmt.Sprintf("1-%d", i+1)
		devices = append(devices, d)
	}
	return devices
}

func TestAgentPrunesOncePerFreshSnapshot(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid(), Sockets: dir}}
	alive, checks := true, 0
	m.runs = func(pid int, domain string) bool {
		if pid != os.Getpid() {
			return false
		}
		checks++
		return alive && domain == "osixia-atoll-debian"
	}
	m.set(true, agentDevices())
	if err := m.Attach("1-1", "debian"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.detachAll)
	checks = 0
	s := m.Agent()
	if checks != 1 || len(s.Devices) != 4 || s.Devices[0].Environment != "debian" {
		t.Fatalf("%d process checks, snapshot=%v", checks, s)
	}
	s.Devices[0].Interfaces[0].Class = 0
	if m.Agent().Devices[0].Interfaces[0].Class == 0 {
		t.Fatal("snapshot modified the authoritative inventory")
	}
	alive = false
	s = m.Agent()
	if s.Devices[0].Environment != "" {
		t.Fatal("stopped environment kept its USB attribution")
	}
	if c, err := net.Dial("unix", filepath.Join(dir, "1-1.sock")); err == nil {
		c.Close()
		t.Fatal("stopped environment kept its relay socket")
	}
}

func BenchmarkAgentInventoryWithAssignment(b *testing.B) {
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid()}, connected: true, devices: agentDevices(), relays: map[string]*relay{"1-1": {environment: "debian", uid: os.Getuid()}}}
	checks := 0
	targetPID := os.Getpid()
	if value := os.Getenv("OSIXIA_ATOLL_AGENT_BENCH_PID"); value != "" {
		var err error
		targetPID, err = strconv.Atoi(value)
		if err != nil || targetPID <= 0 {
			b.Fatal("invalid read-only benchmark PID")
		}
	}
	m.runs = func(pid int, domain string) bool {
		if pid != targetPID {
			return false
		}
		checks++
		return domain == "osixia-atoll-debian"
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if s := m.Agent(); len(s.Devices) != 4 || s.Devices[0].Environment != "debian" {
			b.Fatal("assignment lost")
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(checks)/float64(b.N), "identity-checks/op")
}

// Locked, the islets get no device, and those given are taken back.
func TestIsletsLocked(t *testing.T) {
	dir := t.TempDir()
	locked := false
	m := &Manager{Passes: allPass, Config: Config{UID: os.Getuid(), Sockets: dir}, IsletsLocked: func() bool { return locked }}
	m.runs = func(pid int, domain string) bool { return pid == os.Getpid() && domain == "osixia-atoll-debian" }
	m.set(true, agentDevices())
	t.Cleanup(m.detachAll)
	if err := m.Attach("1-1", "debian"); err != nil {
		t.Fatal(err)
	}
	locked = true
	if err := m.Attach("1-2", "debian"); err == nil {
		t.Fatal("given while locked")
	}
	m.DetachIslets()
	if m.Holder("1-1") != "" {
		t.Fatal("kept while locked")
	}
	if c, err := net.Dial("unix", filepath.Join(dir, "1-1.sock")); err == nil {
		c.Close()
		t.Fatal("relay socket kept while locked")
	}
}

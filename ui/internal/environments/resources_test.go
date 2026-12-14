package environments

import (
	"context"
	"testing"
	"time"
)

func TestCPUPercent(t *testing.T) {
	now := time.Now()
	previous := cpuSample{at: now, total: 1_000_000_000, domainID: "4", cpus: 4}
	current := cpuSample{at: now.Add(2 * time.Second), total: 3_000_000_000, domainID: "4", cpus: 4}
	if got := cpuPercent(previous, current); got == nil || *got != 25 {
		t.Fatalf("expected 25%% of four CPUs, got %v", got)
	}
	for _, tc := range []struct {
		name              string
		previous, current cpuSample
	}{
		{"first sample", cpuSample{}, current},
		{"restarted domain", previous, cpuSample{at: current.at, total: current.total, domainID: "5", cpus: 4}},
		{"reset counter", previous, cpuSample{at: current.at, total: 1, domainID: "4", cpus: 4}},
		{"hidden page", previous, cpuSample{at: now.Add(time.Minute), total: current.total, domainID: "4", cpus: 4}},
		{"overlapping request", previous, previous},
		{"no CPU count", previous, cpuSample{at: current.at, total: current.total, domainID: "4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cpuPercent(tc.previous, tc.current); got != nil {
				t.Fatalf("unexpected percentage %v", *got)
			}
		})
	}
	current.total = 99_000_000_000
	if got := cpuPercent(previous, current); got == nil || *got != 100 {
		t.Fatal("CPU total including emulator overhead must not exceed 100%")
	}
}

func TestSimulatedResourcesAndUnknownEnvironment(t *testing.T) {
	ctx := context.Background()
	engine := &Simulated{}
	m := &Manager{Engine: engine}
	if _, err := m.Resources(ctx, "unknown"); err == nil {
		t.Fatal("unknown environment accepted")
	}
	for _, state := range []State{StateOff, StateRunning, StatePaused, StateSaved} {
		if err := engine.set("debian", state); err != nil {
			t.Fatal(err)
		}
		got, err := m.Resources(ctx, "debian")
		if err != nil || !got.Simulated || got.DiskBytes == nil || got.MemoryBytes == nil || got.CPUPercent == nil {
			t.Fatalf("incomplete simulated statistics: %+v, %v", got, err)
		}
		if state == StateOff && (*got.CPUPercent != 0 || *got.MemoryBytes != 0) {
			t.Fatal("closed environment still consumes CPU or memory")
		}
		if state == StateSaved && *got.MemoryBytes == 0 {
			t.Fatal("standby incorrectly hides resident memory")
		}
	}
}

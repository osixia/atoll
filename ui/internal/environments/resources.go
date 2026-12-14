package environments

import (
	"context"
	"errors"
	"math"
	"time"
)

// Resources reports host disk allocation and resident memory in bytes. A nil
// value means unavailable, including CPU until two recent samples exist.
// CPUPercent is relative to the CPUs assigned to the environment, from 0 to 100.
type Resources struct {
	DiskBytes       *uint64  `json:"diskBytes"`
	SharedBaseBytes *uint64  `json:"sharedBaseBytes"`
	MemoryBytes     *uint64  `json:"memoryBytes"`
	CPUPercent      *float64 `json:"cpuPercent"`
	Simulated       bool     `json:"simulated"`
}

type resourceEngine interface {
	Resources(context.Context, string) (Resources, error)
}

// Resources is read on demand by the environment page, never by Snapshot or
// a background poller. Missing measurements do not block the other controls.
func (m *Manager) Resources(ctx context.Context, id string) (Resources, error) {
	if _, ok := Find(id); !ok {
		return Resources{}, errors.New(errUnknown)
	}
	engine, ok := m.Engine.(resourceEngine)
	if !ok {
		return Resources{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return engine.Resources(ctx, id)
}

type cpuSample struct {
	at       time.Time
	total    uint64
	domainID string
	cpus     uint64
}

func cpuPercent(previous, current cpuSample) *float64 {
	elapsed := current.at.Sub(previous.at)
	if previous.at.IsZero() || elapsed < 100*time.Millisecond || elapsed > 10*time.Second ||
		current.domainID == "" || previous.domainID != current.domainID ||
		current.cpus == 0 || previous.cpus != current.cpus || current.total < previous.total {
		return nil
	}
	percent := math.Min(100, 100*float64(current.total-previous.total)/float64(elapsed.Nanoseconds())/float64(current.cpus))
	return &percent
}

// Resources asks osixia-atoll-agent what the islet uses (managedUse).
func (l *Libvirt) Resources(ctx context.Context, id string) (Resources, error) {
	return l.managedUse(ctx, id)
}

func (s *Simulated) Resources(ctx context.Context, id string) (Resources, error) {
	state, err := s.State(ctx, id)
	if err != nil {
		return Resources{}, err
	}
	disk, memory, cpu := uint64(8_200_000_000), uint64(0), float64(0)
	if id == "internet" {
		disk = 600_000_000
	}
	if state == StateRunning || state == StatePaused {
		memory = 1_600_000_000
	} else if state == StateSaved {
		memory = 80_000_000
	}
	if state == StateRunning {
		cpu = 7
	}
	shared := uint64(4_500_000_000)
	return Resources{DiskBytes: &disk, SharedBaseBytes: &shared, MemoryBytes: &memory, CPUPercent: &cpu, Simulated: true}, nil
}

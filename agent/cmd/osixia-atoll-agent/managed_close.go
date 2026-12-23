package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The time each islet is given to stop cleanly, and the closing of the
// islets when nobody is there (ARCHITECTURE.md 11.1.2).

// closeAsk is how often a clean stop is asked again of a guest that does not
// follow it, and closePoll how often its state is read meanwhile; moved by
// tests.
var (
	closeAsk  = 10 * time.Second
	closePoll = 500 * time.Millisecond
)

// closeTime is the time the islet id is given to stop cleanly: that of its
// policy, else by the system of its verified manifest (policy.CloseTime),
// Linux when the list does not know it.
func (m *managedIslets) closeTime(id string, owners *envlist.List, p policy.Policy) time.Duration {
	named, windows := policy.Named{Key: id}, false
	for _, e := range owners.Entries() {
		if e.ID == id {
			named, windows = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet), e.System == "windows"
			break
		}
	}
	return p.CloseTime(named, windows)
}

// imposedAllotment is the memory and the processors the islet id starts
// with (ARCHITECTURE.md 11.1.1): what the policy imposes, whatever the
// interface asks; otherwise what it asks, the choice of the person or what
// the policy offers, 0 for that of the islet. applyAllotment bounds both to
// what the computer can give.
func (m *managedIslets) imposedAllotment(id string, owners *envlist.List, p policy.Policy, memoryMiB, cpus uint32) (uint32, uint32) {
	named := policy.Named{Key: id}
	for _, e := range owners.Entries() {
		if e.ID == id {
			named = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
			break
		}
	}
	r := p.IsletOf(named)
	if r.MemoryMiB != nil && r.MemoryMiB.Imposed {
		memoryMiB = uint32(r.MemoryMiB.Value)
	}
	if r.CPUs != nil && r.CPUs.Imposed {
		cpus = uint32(r.CPUs.Value)
	}
	return memoryMiB, cpus
}

// Keep every islet in the close pass, including its companion cleanup,
// but only count open islets for the net. One bounded read for all of
// them; if libvirt fails, preserve the budget of every possible guest.
func (m *managedIslets) closeTimes(ctx context.Context, owners *envlist.List, owner string, p policy.Policy, most time.Duration) (map[string]time.Duration, time.Duration) {
	times := m.closeLimits(owners, owner, p, most)
	if len(times) == 0 {
		return times, 0
	}
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := sysvm.Virsh(check, nil, "domstats", "--state", "--raw")
	return times, longestOpen(times, string(out), err)
}

func longestOpen(times map[string]time.Duration, out string, err error) time.Duration {
	states, seen := parseDomainStates(out)
	var longest time.Duration
	for id, limit := range times {
		name := agentipc.EnvironmentDomain(id)
		if err == nil && (!seen[name] || states[name] == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF) {
			continue
		}
		longest = max(longest, limit)
	}
	return longest
}

func (m *managedIslets) closeLimits(owners *envlist.List, owner string, p policy.Policy, most time.Duration) map[string]time.Duration {
	times := map[string]time.Duration{}
	for id, d := range m.snapshot() {
		if d.owner != owner {
			continue
		}
		t := m.closeTime(id, owners, p)
		if most > 0 {
			t = min(t, most)
		}
		times[id] = t
	}
	return times
}

// closeUnattended closes the islets in times when nobody is there: each
// asked to stop cleanly, again every closeAsk, then cut when still on at the
// end of its time. A paused islet is resumed to close, its screens staying
// withdrawn; none ever starts. It returns once every one is off, or could
// not be read.
func (m *managedIslets) closeUnattended(ctx context.Context, station *stationLock, times map[string]time.Duration, deadline func(time.Duration) time.Time) {
	var wg sync.WaitGroup
	for id, d := range m.snapshot() {
		limit, ok := times[id]
		if !ok {
			continue
		}
		wg.Go(func() {
			if err := m.closeOne(ctx, station, id, d, func() time.Time { return deadline(limit) }); err != nil {
				log.Printf("managed islet %s: not closed at the turning off: %v", id, err)
			}
		})
	}
	wg.Wait()
}

func (m *managedIslets) closeOne(ctx context.Context, station *stationLock, id string, d *managedIslet, cutAt func() time.Time) error {
	var asked time.Time
	for {
		off, err := m.closeStep(ctx, station, id, d, &asked, cutAt)
		if err != nil || off {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(closePoll):
		}
	}
}

// closeStep reads the state of the islet and asks, or cuts, what is due;
// it tells whether the islet is off. Under the operations of the islet and
// the gate of the lock, as any change of an islet.
func (m *managedIslets) closeStep(ctx context.Context, station *stationLock, id string, d *managedIslet, asked *time.Time, cutAt func() time.Time) (bool, error) {
	d.op.Lock()
	defer d.op.Unlock()
	check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	var off bool
	var err error
	station.transition(func(agentv1.StationLock_Phase) {
		var virsh func(context.Context, string) ([]byte, error)
		if virsh, err = m.virsh(check, id, d.uuid); err != nil {
			return
		}
		var state agentv1.PilotIsletState
		if state, err = readPilotIsletState(check, virsh); err != nil {
			return
		}
		switch {
		case state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF:
			off = true
			if d.companions {
				if err := d.stopCompanions(); err != nil {
					log.Printf("managed islet %s: %v", id, err)
				}
			}
		case !time.Now().Before(cutAt()):
			log.Printf("managed islet %s: still on at the end of its time, cut", id)
			_, err = virsh(check, "destroy")
		case time.Since(*asked) >= closeAsk:
			m.room.closing(id)
			if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED {
				if _, err = virsh(check, "resume"); err != nil {
					return
				}
			}
			if _, err = virsh(check, "shutdown"); err == nil {
				*asked = time.Now()
			}
		}
	})
	return off, err
}

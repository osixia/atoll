package main

import (
	"context"
	"errors"
	"sync"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/upower"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const energyFile = "energy.pb"

// Only the usual profile and the switch belong to the personal space.
// An override lasts for the current discharge and never changes the policy.
type energy struct {
	// Never hold mu over a bus call. A slow profile service must not delay
	// the battery warning or the emergency shutdown.
	serial                  sync.Mutex
	generation              uint64
	mu                      sync.Mutex
	files                   personaldir.Files
	choices                 *agentv1.EnergyChoices
	temporary               string
	laptop, battery, failed bool
	policy                  func() policy.Policy
	apply                   func(context.Context, string) error
	changed                 func()
	wake                    chan struct{}
}

func newEnergy(given func() policy.Policy, changed func()) *energy {
	return &energy{policy: given, changed: changed, apply: upower.ApplyProfile, choices: &agentv1.EnergyChoices{}, wake: make(chan struct{}, 1)}
}

func (e *energy) reload(f personaldir.Files) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.generation++
	e.files = nil
	e.choices = &agentv1.EnergyChoices{}
	e.temporary = ""
	e.failed = false
	if _, closed := f.(personaldir.Closed); !closed {
		e.files = f
		var c agentv1.EnergyChoices
		if data, err := f.Read(energyFile, 256); err == nil && strict.Unmarshal(data, &c) == nil && (c.Profile == "" || upower.KnownProfile(c.Profile)) {
			e.choices = &c
		}
	}
	e.refresh()
}

func (e *energy) policyChanged() {
	e.mu.Lock()
	e.generation++
	e.mu.Unlock()
	e.refresh()
}

func (e *energy) refresh() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Changes of charge alone do not trigger work. Losing UPower temporarily
// is not evidence that the computer was plugged back in.
func (e *energy) supply(r upower.Reading) {
	if !r.Measured {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	on := r.Laptop && r.OnBattery
	if e.laptop == r.Laptop && e.battery == on {
		return
	}
	e.generation++
	e.laptop, e.battery = r.Laptop, on
	if !on {
		e.temporary = ""
	}
	e.refresh()
}

func (e *energy) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.wake:
			e.reconcile(ctx)
		}
	}
}

func (e *energy) reconcile(ctx context.Context) {
	e.serial.Lock()
	defer e.serial.Unlock()
	e.mu.Lock()
	if e.files == nil {
		e.mu.Unlock()
		return
	}
	gen := e.generation
	p := e.policy()
	if policy.Imposed(p.PowerProfile, p.Imposed) || policy.Imposed(p.OptimizeOnBattery, p.Imposed) {
		e.temporary = ""
	}
	_, _, want := e.target(p, e.choices, e.temporary)
	e.mu.Unlock()
	err := e.apply(ctx, want)
	e.mu.Lock()
	if gen == e.generation {
		e.failed = err != nil
	}
	e.mu.Unlock()
	e.changed()
}

func (e *energy) target(p policy.Policy, c *agentv1.EnergyChoices, temp string) (usual string, optimize bool, want string) {
	usual = c.Profile
	if s := p.PowerProfile; s != nil && (usual == "" || policy.Imposed(s, p.Imposed)) {
		usual = s.Value
	}
	if usual == "" {
		usual = "balanced"
	}
	optimize = c.OptimizeOnBattery == nil || c.GetOptimizeOnBattery()
	if s := p.OptimizeOnBattery; s != nil && (c.OptimizeOnBattery == nil || policy.Imposed(s, p.Imposed)) {
		optimize = s.Value
	}
	want = usual
	if optimize && e.battery {
		want = "power-saver"
		if temp != "" && !policy.Imposed(p.PowerProfile, p.Imposed) && !policy.Imposed(p.OptimizeOnBattery, p.Imposed) {
			want = temp
		}
	}
	return
}

func (e *energy) state(b *agentv1.BatteryGuard) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.files == nil {
		return
	}
	b.UsualProfile, b.OptimizeOnBattery, _ = e.target(e.policy(), e.choices, e.temporary)
	b.OnLaptopBattery = e.battery
	b.ProfileFailed = e.failed
}

func (e *energy) set(ctx context.Context, change *agentv1.EnergyChoices) error {
	if change == nil || (change.Profile == "") == (change.OptimizeOnBattery == nil) {
		return upower.ErrProfile
	}
	e.serial.Lock()
	defer e.serial.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.files == nil {
		return personaldir.ErrClosed
	}
	p := e.policy()
	next := proto.Clone(e.choices).(*agentv1.EnergyChoices)
	temporary := ""
	_, auto, old := e.target(p, e.choices, e.temporary)
	locked := func(key string) error {
		return errors.New("Ce réglage est fixé " + policy.SetBy(p.Locked, key) + ".")
	}
	if change.OptimizeOnBattery != nil {
		if policy.Imposed(p.OptimizeOnBattery, p.Imposed) {
			return locked("optimizeOnBattery")
		}
		if !e.laptop {
			return errors.New("Aucune batterie de portable détectée.")
		}
		next.OptimizeOnBattery = proto.Bool(change.GetOptimizeOnBattery())
	} else {
		if !upower.KnownProfile(change.Profile) {
			return upower.ErrProfile
		}
		if policy.Imposed(p.PowerProfile, p.Imposed) {
			return locked("powerProfile")
		}
		if auto && e.battery {
			if policy.Imposed(p.OptimizeOnBattery, p.Imposed) {
				return locked("optimizeOnBattery")
			}
			temporary = change.Profile
		} else {
			next.Profile = change.Profile
		}
	}
	_, _, want := e.target(p, next, temporary)
	gen := e.generation
	e.mu.Unlock()
	err := e.apply(ctx, want)
	e.mu.Lock()
	if err != nil {
		return err
	}
	if e.generation != gen || ctx.Err() != nil {
		e.refresh()
		return errors.New("Les conditions ont changé. Réessayez.")
	}
	if temporary == "" {
		data, err := proto.Marshal(next)
		if err == nil {
			err = e.files.Write(energyFile, data)
		}
		if err != nil {
			if old != want {
				e.refresh()
			}
			return err
		}
	}
	e.choices, e.temporary, e.failed = next, temporary, false
	return nil
}

func withEnergy(call func(context.Context, *agentv1.Request) *agentv1.Response, e *energy) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SET_ENERGY {
			return call(ctx, r)
		}
		err := e.set(ctx, r.Energy)
		if err == nil {
			e.changed()
		}
		res := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}
}

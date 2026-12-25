package main

import (
	"context"
	"log"
	"reflect"
	"sync"

	"github.com/osixia/atoll/contracts/clockchange"
)

// clocked is a system VM that takes the time of the computer.
type clocked interface {
	GiveClock(context.Context) error
}

// followClock gives the system VMs the time of the computer each time its
// clock is set or it resumes (ARCHITECTURE.md 11.6, « Heure »), until ctx
// ends. Each VM gets it at its connection too: this only follows the changes.
func (s *stack) followClock(ctx context.Context) {
	changed, err := clockchange.Follow(ctx)
	if err != nil {
		log.Printf("clock: changes not followed: %v", err)
		return
	}
	for range changed {
		if s.clockSet != nil {
			s.clockSet()
		}
		giveClock(ctx, map[string]clocked{
			"network": s.Network(), "firewall": s.Firewall(), "VPN": s.Tunnel(), "USB": s.USB(), "Bluetooth": s.Bluetooth(),
		})
	}
	if ctx.Err() == nil {
		log.Print("clock: changes no longer followed")
	}
}

// giveClock gives the time to each VM that runs, together: one that does not
// answer keeps the others waiting for nothing.
func giveClock(ctx context.Context, vms map[string]clocked) {
	var given sync.WaitGroup
	for name, vm := range vms {
		if reflect.ValueOf(vm).IsNil() {
			continue
		}
		given.Go(func() {
			if err := vm.GiveClock(ctx); err != nil && ctx.Err() == nil {
				log.Printf("clock: %s VM: %v", name, err)
			}
		})
	}
	given.Wait()
}

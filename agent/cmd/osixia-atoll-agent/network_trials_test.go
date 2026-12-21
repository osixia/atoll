package main

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// Leave virsh out of PATH. Only the agent's watcher runs here.
func watchTrial(t *testing.T, run func(*testing.T, *portalVM)) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		p := &portalVM{open: true, computer: func() policy.Computer { return policy.Computer{} }, refused: func() bool { return false }, detected: func() bool { return true }, check: func(context.Context) {}}
		defer func() {
			if w := p.watch.Load(); w != nil {
				w.cancel()
			}
			synctest.Wait()
		}()
		run(t, p)
	})
}

func TestNetworkTrialsPortalProbeCadence(t *testing.T) {
	watchTrial(t, func(t *testing.T, p *portalVM) {
		var detected atomic.Bool
		detected.Store(true)
		p.detected = detected.Load
		var probes atomic.Int32
		p.check = func(context.Context) { probes.Add(1) }
		p.startWatch()
		synctest.Wait()
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if probes.Load() != 0 {
			t.Fatal("early poll")
		}
		p.checkNow()
		synctest.Wait()
		if probes.Load() != 1 {
			t.Fatal("manual probe missing")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if probes.Load() != 2 {
			t.Fatal("manual probe postponed periodic check")
		}
		detected.Store(false)
		p.networkChanged()
		synctest.Wait()
		if p.isOpen() || p.watch.Load() != nil {
			t.Fatal("watch survived connection")
		}
		detected.Store(true)
		p.checkNow()
		time.Sleep(time.Minute)
		synctest.Wait()
		if probes.Load() != 2 {
			t.Fatal("probe after closure")
		}
	})
}

func TestNetworkTrialsPortalBusyProbe(t *testing.T) {
	watchTrial(t, func(t *testing.T, p *portalVM) {
		unblock := make(chan struct{})
		var probes atomic.Int32
		p.check = func(context.Context) { probes.Add(1); <-unblock }
		p.startWatch()
		p.checkNow()
		synctest.Wait()
		for range 20 {
			p.checkNow()
		}
		synctest.Wait()
		close(unblock)
		synctest.Wait()
		if probes.Load() != 2 {
			t.Fatalf("got %d probes for one in flight and one queued", probes.Load())
		}
	})
}

func TestNetworkTrialsPortalReopenAfterExpiry(t *testing.T) {
	watchTrial(t, func(t *testing.T, p *portalVM) {
		minutes := 5
		p.computer = func() policy.Computer {
			return policy.Computer{PortalMinutes: &policy.Setting[int]{Value: minutes, Imposed: true}}
		}
		p.startWatch()
		time.Sleep(time.Minute)
		minutes = 2
		p.limitOpening()
		time.Sleep(time.Minute)
		synctest.Wait()
		if p.isOpen() {
			t.Fatal("shortened deadline ignored")
		}
		minutes = 10
		p.open = true
		p.startWatch()
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if !p.isOpen() {
			t.Fatal("previous deadline closed new page")
		}
		time.Sleep(7 * time.Minute)
		synctest.Wait()
		if p.isOpen() {
			t.Fatal("new deadline ignored")
		}
	})
}

func TestNetworkTrialsPortalRefusalWhilePending(t *testing.T) {
	watchTrial(t, func(t *testing.T, p *portalVM) {
		var refused atomic.Bool
		p.refused = refused.Load
		p.pending = func() bool { return true }
		p.detected = func() bool { return false }
		p.check = func(context.Context) { t.Error("probe during reconfiguration") }
		p.startWatch()
		p.checkNow()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if !p.isOpen() {
			t.Fatal("pending page lost")
		}
		refused.Store(true)
		p.networkChanged()
		synctest.Wait()
		if p.isOpen() {
			t.Fatal("policy change did not revoke pending page")
		}
	})
}

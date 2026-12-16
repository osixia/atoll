package agentclient

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestWatchRefreshesOnlyAffectedDevices(t *testing.T) {
	c, ipc := clientFixture()
	ctx := context.Background()
	var last observed
	check := func(wantChange, wantDevices bool) {
		t.Helper()
		change, devices, err := c.follow(ctx, &last)
		if !errors.Is(err, ipc.err) || change != wantChange || devices != wantDevices {
			t.Fatalf("changed %t, devices %t, error %v", change, devices, err)
		}
	}
	r := ipc.response
	r.Instance = 1
	check(true, true)
	r.Revision++
	check(false, false)
	r.StationLock = &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_LOCKED}
	check(true, false)
	r.StationLock.SpaceSetAside = true
	check(true, false)
	r.Battery = &agentv1.BatteryGuard{Low: true}
	check(true, false)
	r.Input = &agentv1.InputSettings{Keyboard: &agentv1.KeyboardSettings{Layout: "fr"}}
	check(true, false)
	r.NetworkVm = &agentv1.NetworkVm{Connected: true}
	check(true, false)
	r.Vpns[0].Link = "failed"
	check(true, false)
	r.FileSends = []*agentv1.FileSendState{{}}
	check(true, false)
	r.UsbVm = &agentv1.UsbVm{Connected: true}
	check(true, true)
	r.BluetoothVm = &agentv1.BluetoothVm{Ready: true}
	check(true, true)
	r.DeviceAccess = &agentv1.DeviceAccess{SpeakersDisabled: true}
	check(true, true)
	r.Holdings = []*agentv1.Holding{{Function: agentv1.HeldFunction_HELD_FUNCTION_NETWORK, Changing: true}}
	check(true, true)
	r.Holdings[0].Changing = false
	r.Holdings[0].TrialUntil = 42
	check(true, true)
	check(false, false)
	ipc.response, ipc.err = nil, errors.New("agent unavailable")
	check(true, true)
	check(false, false)
	ipc.response, ipc.err = r, nil
	check(true, true)
	r.Instance++
	check(true, true)
}

// An action may publish a new state before the next watch starts. Its
// response must still reach the desktop, even if the watch sees no change.
func TestActionBetweenWatches(t *testing.T) {
	c, ipc := clientFixture()
	ctx := context.Background()
	var last observed
	if _, _, err := c.follow(ctx, &last); err != nil {
		t.Fatal(err)
	}
	ipc.response.StationLock = &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_LOCKED}
	if err := c.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if notify, devices, err := c.follow(ctx, &last); !notify || devices || err != nil {
		t.Fatalf("lock notification %t, devices %t, error %v", notify, devices, err)
	}
	if notify, _, err := c.follow(ctx, &last); notify || err != nil {
		t.Fatalf("duplicate notification %t, error %v", notify, err)
	}
}

func TestWatchKeepsLockUntilConfirmedRelease(t *testing.T) {
	c, ipc := clientFixture()
	ctx := t.Context()
	var last observed
	check := func(want string) {
		t.Helper()
		c.follow(ctx, &last)
		if got := c.StationLock().Phase; got != want {
			t.Fatalf("phase %q, want %q", got, want)
		}
	}
	ipc.response.Instance = 7
	ipc.response.StationLock = &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_LOCKED, Revision: 12}
	check("locked")
	ipc.response, ipc.err = nil, errors.New("offline")
	check("locked")
	ipc.response, ipc.err = &agentv1.Response{Instance: 8}, nil
	check("locked")
	ipc.response.StationLock = &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_LOCKED, Revision: 2}
	check("locked")
	c.publish(7, &agentv1.Response{Instance: 7, StationLock: &agentv1.StationLock{Revision: 13}}, nil)
	if c.StationLock().Phase != "locked" {
		t.Fatal("late reply released the screen")
	}
	ipc.response.StationLock = &agentv1.StationLock{Revision: 1}
	check("locked")
	ipc.response.StationLock = &agentv1.StationLock{Revision: 3}
	check("")
}

func TestRequiredRetryOnlyOnAgentRequest(t *testing.T) {
	c, ipc := clientFixture()
	var last observed
	calls := 0
	c.OnRequiredRetry = func() { calls++ }
	for _, step := range []struct {
		instance, retry uint64
		want            int
	}{
		{1, 0, 0}, {1, 1, 1}, {1, 0, 1}, {1, 1, 1}, {1, 2, 2}, {2, 0, 2}, {2, 1, 3},
	} {
		ipc.response.Instance = step.instance
		ipc.response.Revision++
		ipc.response.RequiredIsletsRetry = step.retry
		ipc.response.Battery = &agentv1.BatteryGuard{Low: ipc.response.Revision%2 == 0}
		if _, _, err := c.follow(t.Context(), &last); err != nil || calls != step.want {
			t.Fatalf("step %+v: %d retries, %v", step, calls, err)
		}
	}
}

func TestPortalProbeOncePerRequest(t *testing.T) {
	c, ipc := clientFixture()
	var last observed
	probes := 0
	c.OnPortalProbe = func() {
		c.PortalCheck() // outside the client lock
		probes++
	}
	for _, seq := range []uint64{0, 1, 1, 0, 2, 1, 2} {
		ipc.response.Instance = 1
		ipc.response.Revision++
		ipc.response.PortalProbe = seq
		if _, _, err := c.follow(t.Context(), &last); err != nil {
			t.Fatal(err)
		}
	}
	if probes != 2 {
		t.Fatalf("%d probes for two requests", probes)
	}
}

// A new instance of the agent is told once, not the first one.
func TestAgentRestartedOnNewInstance(t *testing.T) {
	c, ipc := clientFixture()
	var last observed
	restarts := 0
	c.OnAgentRestarted = func() { restarts++ }
	for _, step := range []struct {
		instance uint64
		want     int
	}{{1, 0}, {1, 0}, {2, 1}, {2, 1}, {3, 2}} {
		ipc.response.Instance = step.instance
		ipc.response.Revision++
		if _, _, err := c.follow(t.Context(), &last); err != nil || restarts != step.want {
			t.Fatalf("step %+v: %d restarts, %v", step, restarts, err)
		}
	}
}

func TestSystemProgressWatch(t *testing.T) {
	c, ipc := clientFixture()
	var last observed
	c.follow(t.Context(), &last)
	calls := 0
	c.OnSystemProgress = func() { calls++; _ = c.SystemProgress() }
	for _, n := range []uint64{120, 120, 240, 0} {
		ipc.response.Revision++
		ipc.response.SystemReadBytes = n
		ipc.response.SystemKeyBytes = n / 2
		notify, devices, err := c.follow(t.Context(), &last)
		if notify || devices || err != nil || c.SystemProgress() != (SystemProgress{ReadBytes: n, KeyBytes: n / 2}) {
			t.Fatal(notify, devices, err, c.SystemProgress())
		}
	}
	if calls != 3 {
		t.Fatal(calls)
	}
}

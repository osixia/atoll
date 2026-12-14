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

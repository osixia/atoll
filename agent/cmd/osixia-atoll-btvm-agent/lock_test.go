package main

import (
	"context"
	"testing"

	"github.com/godbus/dbus/v5"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
)

func TestLockRevokesPendingAndQueuedCommands(t *testing.T) {
	const path dbus.ObjectPath = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"
	answer := make(chan bool, 1)
	b := &blue{pairing: map[dbus.ObjectPath]btvmv1.Error{path: 0}, codes: map[dbus.ObjectPath]pairCode{path: {code: "123456", confirm: true}}, answers: map[dbus.ObjectPath]chan bool{path: answer}}
	a := pairAgent{b}
	ctx, cancel := context.WithCancel(t.Context())
	if a.RequestAuthorization(path) != nil {
		t.Fatal("active pairing refused")
	}
	cancel()
	b.revoke()
	if a.RequestAuthorization(path) == nil || a.AuthorizeService(path, "") == nil || a.RequestConfirmation(path, 123456) == nil {
		t.Fatal("revoked pairing approved")
	}
	select {
	case allowed := <-answer:
		if allowed {
			t.Fatal("comparison approved")
		}
	default:
		t.Fatal("comparison still pending")
	}
	if len(b.codes) != 0 {
		t.Fatal("comparison still shown")
	}
	for _, cmd := range []*btvmv1.Command{
		{Action: &btvmv1.Command_Connect{Connect: "AA:BB:CC:DD:EE:01"}},
		{Action: &btvmv1.Command_Pair{Pair: "AA:BB:CC:DD:EE:01"}},
		{Action: &btvmv1.Command_Discover{Discover: true}},
	} {
		if b.command(ctx, cmd) != btvmv1.Error_ERROR_REJECTED {
			t.Fatal("queued command not revoked")
		}
	}
}

// A successful reply can already be in transit when BlueZ is cancelled.
type lockDuringPair struct {
	dbus.BusObject
	lock func()
	t    *testing.T
}

func (d lockDuringPair) CallWithContext(_ context.Context, method string, _ dbus.Flags, _ ...any) *dbus.Call {
	if method != deviceIface+".Pair" {
		d.t.Errorf("unexpected call after revocation: %s", method)
	} else {
		d.lock()
	}
	return &dbus.Call{}
}

func TestLockRevokesSuccessfulPairBeforeTrust(t *testing.T) {
	b := &blue{pairing: map[dbus.ObjectPath]btvmv1.Error{}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	device := lockDuringPair{t: t, lock: func() { cancel(); b.revoke() }}
	if got := b.pair(ctx, "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01", device); got != btvmv1.Error_ERROR_REJECTED {
		t.Fatalf("late pairing: %v", got)
	}
}

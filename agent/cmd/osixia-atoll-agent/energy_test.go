package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/upower"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

func TestEnergySwitchAndTemporaryChoice(t *testing.T) {
	ctx := t.Context()
	var active string
	var p policy.Policy
	e := newEnergy(func() policy.Policy { return p }, func() {})
	e.apply = func(_ context.Context, s string) error { active = s; return nil }
	f := memFiles{}
	e.reload(f)
	supply := func(on bool, want string) {
		t.Helper()
		e.supply(upower.Reading{Measured: true, Laptop: true, OnBattery: on})
		e.reconcile(ctx)
		if active != want {
			t.Fatalf("profile %q, want %q", active, want)
		}
	}
	supply(false, "balanced")
	if err := e.set(ctx, &agentv1.EnergyChoices{Profile: "performance"}); err != nil {
		t.Fatal(err)
	}
	supply(true, "power-saver")
	if err := e.set(ctx, &agentv1.EnergyChoices{Profile: "balanced"}); err != nil {
		t.Fatal(err)
	}
	e.supply(upower.Reading{})
	supply(true, "balanced")
	var b agentv1.BatteryGuard
	e.state(&b)
	if !b.OptimizeOnBattery || b.UsualProfile != "performance" || !b.OnLaptopBattery {
		t.Fatal(&b)
	}
	supply(false, "performance")
	supply(true, "power-saver")
	if err := e.set(ctx, &agentv1.EnergyChoices{OptimizeOnBattery: proto.Bool(false)}); err != nil || active != "performance" {
		t.Fatal(err, active)
	}
	e.reload(personaldir.Closed{})
	if err := e.set(ctx, &agentv1.EnergyChoices{Profile: "balanced"}); err == nil {
		t.Fatal("closed")
	}
	e.reload(f)
	supply(true, "performance")
	e.reload(memFiles{})
	supply(true, "power-saver")
	e.supply(upower.Reading{Measured: true, OnBattery: true})
	e.reconcile(ctx)
	if active != "balanced" {
		t.Fatal("UPS changed laptop profile")
	}
	p.PowerProfile = &policy.Setting[string]{Value: "performance", Imposed: true}
	supply(true, "power-saver")
	if err := e.set(ctx, &agentv1.EnergyChoices{Profile: "balanced"}); err == nil {
		t.Fatal("usual profile imposed")
	}
	supply(false, "performance")
}

func TestEnergyMDMLocks(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	anchor := policy.MDMAnchor{Key: testMDMKey.Public().(ed25519.PublicKey), Computer: "poste-01"}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMPerson, Person: "p1", Revision: 1, Locks: map[string]policy.Lock{"optimizeOnBattery": policy.LockAll, "powerProfile": policy.LockPerson}, Document: []byte(`{"optimizeOnBattery":{"value":true},"powerProfile":{"value":"performance"}}`)}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(anchor, [][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	p := store.ShownPolicy("p1")
	p.OptimizeOnBattery = &policy.Setting[bool]{Value: false}
	if _, err := store.Set("p1", p); !errors.Is(err, policy.ErrLockedByOrganization) {
		t.Fatal(err)
	}
	p = store.ShownPolicy("p1")
	p.PowerProfile = &policy.Setting[string]{Value: "balanced"}
	if _, err := store.Set("p1", p); err != nil {
		t.Fatal(err)
	}
	e := newEnergy(func() policy.Policy { return store.Effective("p1") }, func() {})
	e.reload(memFiles{})
	e.supply(upower.Reading{Laptop: true, Measured: true, OnBattery: true})
	e.apply = func(context.Context, string) error { t.Fatal("applied forbidden profile"); return nil }
	call := withEnergy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, e)
	for _, choice := range []*agentv1.EnergyChoices{{Profile: "performance"}, {OptimizeOnBattery: proto.Bool(false)}} {
		r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ENERGY, Energy: choice})
		if !strings.Contains(r.Error, policy.SetByOrganization) {
			t.Fatal(r.Error)
		}
	}
	for _, choice := range []*agentv1.EnergyChoices{nil, {}, {Profile: "bad"}, {Profile: "performance", OptimizeOnBattery: proto.Bool(false)}} {
		if e.set(t.Context(), choice) == nil {
			t.Fatal("bad choice accepted")
		}
	}
	e.supply(upower.Reading{Laptop: true, Measured: true})
	e.apply = func(context.Context, string) error { return nil }
	if err := e.set(t.Context(), &agentv1.EnergyChoices{Profile: "performance"}); err != nil {
		t.Fatal(err)
	}
}

func TestEnergyChangeDuringSlowApply(t *testing.T) {
	e := newEnergy(func() policy.Policy { return policy.Policy{} }, func() {})
	f := memFiles{}
	e.reload(f)
	e.supply(upower.Reading{Measured: true, Laptop: true})
	started, release := make(chan struct{}), make(chan struct{})
	e.apply = func(context.Context, string) error { close(started); <-release; return nil }
	done := make(chan error, 1)
	go func() { done <- e.set(t.Context(), &agentv1.EnergyChoices{Profile: "performance"}) }()
	<-started
	arrived := make(chan struct{})
	go func() { e.supply(upower.Reading{Measured: true, Laptop: true, OnBattery: true}); close(arrived) }()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("battery event blocked")
	}
	close(release)
	if err := <-done; err == nil || len(f) != 0 {
		t.Fatal("stale choice saved")
	}
}

package main

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/upower"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func upsOn(supply usbvmv1.UpsSupply, percent int) *usbvmv1.Ups {
	u := &usbvmv1.Ups{BusId: "1-3", Supply: supply}
	if percent >= 0 {
		u.Percentage = proto.Uint32(uint32(percent))
	}
	return u
}

const (
	upsMains   = usbvmv1.UpsSupply_UPS_SUPPLY_MAINS
	upsBattery = usbvmv1.UpsSupply_UPS_SUPPLY_BATTERY
)

func TestUPSOfTheUSBVMDecidesWithoutLaptopBattery(t *testing.T) {
	g, timers, _ := testGuard(t)
	g.Update(upower.Reading{})
	g.UpdateUPS(upsOn(upsBattery, 15))
	if s := g.State(); !s.Low || s.OffAt != 0 || !s.Ups.OnBattery || s.Ups.GetPercentage() != 15 {
		t.Fatalf("at the warning: %v", s)
	}
	g.UpdateUPS(upsOn(upsBattery, 5))
	if g.State().OffAt == 0 {
		t.Fatal("no countdown at the shutdown")
	}
	// Neither the loss of the UPS nor its silence is the mains back.
	for _, u := range []*usbvmv1.Ups{upsOn(0, -1), nil} {
		g.UpdateUPS(u)
		if g.State().OffAt == 0 || (*timers)[0].stopped {
			t.Fatalf("countdown cancelled by %v", u)
		}
	}
	g.UpdateUPS(upsOn(upsMains, 5))
	if s := g.State(); s.OffAt != 0 || s.Low {
		t.Fatalf("mains back: %v", s)
	}
}

func TestUPSWithoutAChargeOnlyWhenCritical(t *testing.T) {
	g, _, _ := testGuard(t)
	u := upsOn(upsBattery, -1)
	g.UpdateUPS(u)
	if s := g.State(); s.Low || s.OffAt != 0 {
		t.Fatalf("an unknown charge taken for an empty one: %v", s)
	}
	u = proto.Clone(u).(*usbvmv1.Ups)
	u.Critical = true
	g.UpdateUPS(u)
	if g.State().OffAt == 0 {
		t.Fatal("no countdown for a critical UPS")
	}
}

func TestLaptopBatteryDecidesBesideAUPS(t *testing.T) {
	g, _, _ := testGuard(t)
	g.Update(upower.Reading{Laptop: true, Measured: true, OnMains: true, Percentage: 90})
	g.UpdateUPS(upsOn(upsBattery, 2))
	if s := g.State(); s.Low || s.OffAt != 0 || s.Ups == nil {
		t.Fatalf("turned off by the UPS: %v", s)
	}
	g.Update(upower.Reading{}) // no longer measured
	if s := g.State(); s.OffAt != 0 {
		t.Fatalf("turned off by the UPS once the battery is not measured: %v", s)
	}
	g.UpdateUPS(upsOn(upsMains, 100))
	g.Update(upower.Reading{Laptop: true, Measured: true, OnBattery: true, Percentage: 4})
	if g.State().OffAt == 0 {
		t.Fatal("the battery of the laptop hidden by the UPS")
	}
}

func TestUPSNeverGoesToAnIslet(t *testing.T) {
	d := &agentv1.UsbDevice{BusId: "1-3", Ups: true, Interfaces: []*agentv1.UsbInterface{{Class: 3}}}
	if kind := usbKind(d); kind != "ups" {
		t.Fatal(kind)
	}
	if toIslets := (&deviceRules{}).refusal(d, "maison"); toIslets == "" {
		t.Fatal("admitted")
	}
}

func TestUPSOfUPowerNeverStandsForTheLaptopBattery(t *testing.T) {
	g, _, _ := testGuard(t)
	g.Update(upower.Reading{Laptop: true}) // there, not measured yet
	g.Update(onBattery(3))
	if s := g.State(); s.Low || s.OffAt != 0 {
		t.Fatalf("turned off by the UPS: %v", s)
	}
}

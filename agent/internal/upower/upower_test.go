package upower

import (
	"math"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestDischargingPercentage(t *testing.T) {
	props := map[string]dbus.Variant{"State": dbus.MakeVariant(uint32(stateDischarging))}
	for _, value := range []any{nil, "0", uint32(0), math.NaN(), -1.0, 101.0, 0.0, 5.2} {
		if value != nil {
			props["Percentage"] = dbus.MakeVariant(value)
		}
		r := reading(decodeDevice(props))
		valid := value == 0.0 || value == 5.2
		if r.Measured != valid || valid && (!r.OnBattery || r.Percentage != int(value.(float64))) {
			t.Errorf("%T %v: %+v", value, value, r)
		}
	}
}

func TestSupplyWithoutPercentage(t *testing.T) {
	for _, tc := range []struct {
		state          any
		mains, battery bool
	}{
		{uint32(stateCharging), true, false}, {uint32(stateFullyCharged), true, false}, {uint32(statePendingCharge), true, false},
		{uint32(stateDischarging), false, true}, {uint32(stateEmpty), false, true}, {uint32(statePendingDischarge), false, true},
		{nil, false, false}, {uint32(0), false, false}, {uint32(7), false, false}, {int32(stateCharging), false, false},
	} {
		props := map[string]dbus.Variant{}
		if tc.state != nil {
			props["State"] = dbus.MakeVariant(tc.state)
		}
		r := reading(decodeDevice(props))
		if r.Measured || r.OnMains != tc.mains || r.OnBattery != tc.battery {
			t.Errorf("%T %v: %+v", tc.state, tc.state, r)
		}
	}
}

func TestLaptopBatteryBeforeUPS(t *testing.T) {
	ups := device{Type: typeUPS, IsPresent: true, Percentage: 3, State: stateDischarging}
	own := func(percent, full float64, state uint32) device {
		return device{Type: typeBattery, PowerSupply: true, IsPresent: true, Percentage: percent, EnergyFull: full, State: state}
	}
	for name, c := range map[string]struct {
		display device
		devices []device
		want    Reading
	}{
		"laptop on a UPS":      {ups, []device{ups, own(87, 20, stateDischarging)}, Reading{Laptop: true, Measured: true, OnBattery: true, Percentage: 87}},
		"battery not measured": {ups, []device{ups, own(0, 20, 0)}, Reading{Laptop: true}},
		"two batteries":        {ups, []device{ups, own(100, 30, statePendingCharge), own(20, 10, stateDischarging)}, Reading{Laptop: true, Measured: true, OnBattery: true, Percentage: 80}},
		"two, energy unknown":  {ups, []device{ups, own(100, 0, stateCharging), own(20, 0, stateCharging)}, Reading{Laptop: true, OnMains: true}},
		"desktop on a UPS":     {ups, []device{ups, {Type: typeBattery, IsPresent: true, Percentage: 50}}, Reading{Measured: true, OnBattery: true, Percentage: 3}},
		"laptop alone":         {own(40, 20, stateCharging), []device{own(40, 20, stateCharging)}, Reading{Laptop: true, Measured: true, OnMains: true, Percentage: 40}},
		"mains alone":          {device{}, nil, Reading{}},
	} {
		if got := choose(c.display, c.devices); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

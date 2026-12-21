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

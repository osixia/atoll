package power

import (
	"context"
	"math"
	"os"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestSupply(t *testing.T) {
	laptop := device{Type: typeBattery, IsPresent: true, Percentage: 74.4, State: stateDischarging, TimeToEmpty: 4*3600 + 12*60}
	cases := []struct {
		name      string
		display   device
		devices   []device
		threshold int
		source    string
		want      *Battery
	}{
		{"laptop on battery", laptop, nil, 0, SourceBattery,
			&Battery{Percentage: 74, Measured: true, Minutes: 252, Status: "Sur batterie"}},
		{"until the shutdown threshold", laptop, nil, 10, SourceBattery,
			&Battery{Percentage: 74, Measured: true, Minutes: 252 * 64 / 74, Status: "Sur batterie"}},
		{"laptop charging", device{Type: typeBattery, IsPresent: true, Percentage: 40, State: stateCharging, TimeToFull: 3000}, nil, 0, SourceBattery,
			&Battery{Percentage: 40, Measured: true, Charging: true, OnMains: true, Minutes: 50, Status: "En charge"}},
		{"low warning without threshold", device{Type: typeBattery, IsPresent: true, Percentage: 8, State: stateDischarging, WarningLevel: warningLow}, nil, 0, SourceBattery,
			&Battery{Percentage: 8, Measured: true, Low: true, Status: "Sur batterie"}},
		{"UPS during a power cut", device{}, []device{{Type: typeUPS, IsPresent: true, Percentage: 64, State: stateDischarging, TimeToEmpty: 1800, WarningLevel: 2}}, 0, SourceUPS,
			&Battery{Percentage: 64, Measured: true, Minutes: 30, Status: "Coupure de courant, sur la batterie de l’onduleur"}},
		{"unknown charge", device{Type: typeBattery, IsPresent: true}, nil, 0, SourceBattery,
			&Battery{OnMains: true, Status: "Charge inconnue"}},
		{"desktop without reserve", device{}, nil, 0, SourceMains, nil},
	}
	// The warning of the computer, when known, decides the low battery.
	if _, b := supply(device{Type: typeBattery, IsPresent: true, Percentage: 15, State: stateDischarging}, nil, 15, 5); b == nil || !b.Low {
		t.Errorf("not low at the warning of the computer: %+v", b)
	}
	if _, b := supply(device{Type: typeBattery, IsPresent: true, Percentage: 16, State: stateDischarging, WarningLevel: warningLow}, nil, 15, 5); b == nil || b.Low {
		t.Errorf("low above the warning of the computer: %+v", b)
	}
	for _, c := range cases {
		source, b := supply(c.display, c.devices, 0, c.threshold)
		if source != c.source || (b == nil) != (c.want == nil) || (b != nil && *b != *c.want) {
			t.Errorf("%s: %s %+v, want %s %+v", c.name, source, b, c.source, c.want)
		}
	}
}

func TestBatteryHealth(t *testing.T) {
	physical := func(full, design float64) device {
		return device{Type: typeBattery, IsPresent: true, PowerSupply: true, EnergyFull: full, EnergyFullDesign: design}
	}
	for _, tc := range []struct {
		name    string
		devices []device
		want    int // -1 means unknown.
	}{
		{"reported capacity", []device{physical(17.763, 38.017)}, 47},
		{"weighted batteries", []device{physical(10, 20), physical(72, 80)}, 82},
		{"new battery exceeds nominal", []device{physical(51, 50)}, 100},
		{"almost empty capacity remains measurable", []device{physical(0.01, 50)}, 0},
		{"no battery", nil, -1},
		{"missing design capacity", []device{physical(18, 0)}, -1},
		{"missing full capacity", []device{physical(0, 38)}, -1},
		{"partial multi-battery information", []device{physical(10, 20), physical(0, 50)}, -1},
		{"invalid capacity", []device{physical(math.NaN(), 50)}, -1},
		{"infinite design capacity", []device{physical(18, math.Inf(1))}, -1},
		{"negative capacity", []device{physical(-1, 50)}, -1},
		{"overflowing sum", []device{physical(math.MaxFloat64, 50), physical(math.MaxFloat64, 50)}, -1},
		{"ignore peripherals and removed batteries", []device{
			physical(18, 40),
			{Type: typeBattery, IsPresent: true},
			{Type: typeBattery, PowerSupply: true},
			{Type: typeUPS, IsPresent: true, PowerSupply: true},
		}, 45},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := batteryHealth(tc.devices)
			if tc.want == -1 {
				if got != nil {
					t.Fatalf("unknown capacity reported as %d", *got)
				}
			} else if got == nil || *got != tc.want {
				t.Fatalf("health %v, want %d", got, tc.want)
			}
		})
	}
}

func TestHealthIndependentOfChargeAndNotAppliedToUPS(t *testing.T) {
	physical := device{Type: typeBattery, PowerSupply: true, IsPresent: true, EnergyFull: 18, EnergyFullDesign: 40}
	display := device{Type: typeBattery, IsPresent: true, Percentage: 80, State: stateDischarging}
	_, b := supply(display, []device{physical}, 0, 10)
	if b.Health == nil || *b.Health != 45 || b.Percentage != 80 || b.Low {
		t.Fatalf("charge confused with health: %+v", b)
	}
	_, b = supply(display, []device{physical, {Type: typeUPS, IsPresent: true}}, 0, 10)
	if b.Health != nil {
		t.Fatal("UPS received laptop battery health")
	}
}

func TestCurrentCopiesBatteryHealth(t *testing.T) {
	health := 47
	s := New()
	s.state.Battery = &Battery{Health: &health}
	copy := s.Current()
	*copy.Battery.Health = 1
	if *s.Current().Battery.Health != 47 {
		t.Fatal("returned state aliases battery health")
	}
}

// Read only, opt-in: verify the real UPower data path without another watcher.
func TestLiveBatteryHealth(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_POWER_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_POWER_TEST=1 to read UPower")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st, err := New().read(conn)
	if err != nil {
		t.Fatal(err)
	}
	if st.Source != SourceBattery {
		t.Skip("no laptop battery")
	}
	if st.Battery.Health == nil {
		t.Skip("battery does not report original capacity")
	}
	t.Logf("battery retains %d%% of design capacity", *st.Battery.Health)
}

func TestDischargingPercentage(t *testing.T) {
	props := map[string]dbus.Variant{
		"Type":      dbus.MakeVariant(uint32(typeUPS)),
		"IsPresent": dbus.MakeVariant(true),
		"State":     dbus.MakeVariant(uint32(stateDischarging)),
	}
	for _, value := range []any{nil, "0", uint32(0), math.NaN(), -1.0, 101.0, 0.0} {
		if value != nil {
			props["Percentage"] = dbus.MakeVariant(value)
		}
		source, b := supply(device{}, []device{decodeDevice(props)}, 15, 5)
		zero := value == 0.0
		if source != SourceUPS || b == nil || b.Measured != zero || b.Low != zero || !zero && b.Status != "Charge inconnue" {
			t.Errorf("%T %v: %s %+v", value, value, source, b)
		}
	}
}

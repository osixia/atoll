package policy

import "testing"

func TestBatteryThresholds(t *testing.T) {
	if r := (Computer{}).Battery(); r.Warning != DefaultBatteryWarning || r.Shutdown != DefaultBatteryShutdown {
		t.Fatalf("defaults: %v", r)
	}
	for _, c := range []struct {
		warning, shutdown int
		ok                bool
	}{{15, 5, true}, {10, 7, true}, {10, 10, false}, {12, 5, false}, {15, 4, false}} {
		p := Computer{BatteryWarning: &Setting[int]{Value: c.warning}, BatteryShutdown: &Setting[int]{Value: c.shutdown}}
		if err := p.validateBattery(); (err == nil) != c.ok {
			t.Errorf("%d and %d: %v", c.warning, c.shutdown, err)
		}
	}
	// Only the shutdown given: still under the default warning.
	if err := (Computer{BatteryShutdown: &Setting[int]{Value: 10}}).validateBattery(); err != nil {
		t.Errorf("10 %% under the default warning: %v", err)
	}
}

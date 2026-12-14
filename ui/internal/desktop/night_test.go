package desktop

import (
	"encoding/json"
	"testing"

	"github.com/osixia/atoll/ui/internal/display"
)

// A night light saved before the choice of its colours warmed them.
func TestNightLightColorsByDefault(t *testing.T) {
	var n display.NightLight
	if err := json.Unmarshal([]byte(`{"mode":"schedule","from":1200,"to":360,"temperature":2700}`), &n); err != nil {
		t.Fatal(err)
	}
	if !n.Colors {
		t.Errorf("%+v: colours should be warmed", n)
	}
	if err := json.Unmarshal([]byte(`{"mode":"schedule","from":1200,"to":360,"temperature":2700,"colors":false}`), &n); err != nil {
		t.Fatal(err)
	}
	if n.Colors {
		t.Errorf("%+v: colours should be left", n)
	}
}

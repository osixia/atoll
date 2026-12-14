package desktop

import (
	"math"
	"testing"

	"github.com/osixia/atoll/ui/internal/bar"
)

// A compact view stays within its screen: under the bar, above a margin.
func TestScreenRoom(t *testing.T) {
	for _, c := range []struct {
		name   string
		screen bar.Screen
		want   int
	}{
		{"sans écran", bar.Screen{}, math.MaxInt},
		{"768 à 100 %", bar.Screen{Height: 768, Scale: 1}, 768 - bar.Height - 4 - MiniScreenMargin},
		{"1080 à 125 %", bar.Screen{Height: 1080, Scale: 1.25}, int(float64(1080-35-5-10) / 1.25)},
		{"minuscule", bar.Screen{Height: 100, Scale: 1}, MiniMinHeight},
	} {
		if got := screenRoom(c.screen); got != c.want {
			t.Errorf("%s : %d, attendu %d", c.name, got, c.want)
		}
	}
	// On a small screen, the Control centre is held within it.
	if room := screenRoom(bar.Screen{Height: 600, Scale: 1}); room >= MiniMaxHeight {
		t.Errorf("600 px : %d, devrait rester sous %d", room, MiniMaxHeight)
	}
}

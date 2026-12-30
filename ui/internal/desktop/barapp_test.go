package desktop

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/ui/internal/bar"
)

type visibilityWindow struct {
	noWindow
	mu                    sync.Mutex
	shows, hides, updates int
	hidden                chan struct{}
}

func (w *visibilityWindow) Show() { w.mu.Lock(); defer w.mu.Unlock(); w.shows++ }
func (w *visibilityWindow) Hide() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hides++
	if w.hidden != nil {
		w.hidden <- struct{}{}
	}
}
func (w *visibilityWindow) Emit(string, any) { w.mu.Lock(); defer w.mu.Unlock(); w.updates++ }

func TestSecondaryUpdatesDoNotPresentVisibleWindows(t *testing.T) {
	for _, mode := range []BarMode{ModeVeil, ModeBackdrop, ModePlaceholder} {
		t.Run(string(mode), func(t *testing.T) {
			w := &visibilityWindow{}
			b := &BarApp{Info: BarInfo{Mode: mode, Output: "screen"}, Window: w, ctx: context.Background(), ready: true}
			s := &bar.State{OsixiaAtoll: "screen"}
			if mode == ModePlaceholder {
				s.Shown = map[string]bar.Environment{"screen": {}}
			}
			for range 5 {
				b.changed(s)
			}
			if w.shows != 1 || w.hides != 0 || w.updates != 5 {
				t.Fatalf("shows=%d hides=%d updates=%d", w.shows, w.hides, w.updates)
			}
		})
	}
}

func TestVeilReopeningCancelsPendingHide(t *testing.T) {
	w := &visibilityWindow{hidden: make(chan struct{}, 4)}
	b := &BarApp{Info: BarInfo{Mode: ModeVeil}, Window: w, ctx: context.Background()}
	open := &bar.State{OsixiaAtoll: "screen"}
	b.changed(open)
	b.changed(nil)
	b.changed(open)
	select {
	case <-w.hidden:
		t.Fatal("stale hide removed a reopened veil")
	case <-time.After(2 * VeilBlank):
	}
	b.changed(nil)
	select {
	case <-w.hidden:
	case <-time.After(time.Second):
		t.Fatal("veil did not hide after closing")
	}
	b.changed(open)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.shows != 2 || w.hides != 1 {
		t.Fatalf("shows=%d hides=%d", w.shows, w.hides)
	}
}

func TestHiddenDecorationsReceiveOnlyTheClosingUpdate(t *testing.T) {
	for _, mode := range []BarMode{ModeVeil, ModeBackdrop} {
		t.Run(string(mode), func(t *testing.T) {
			w := &visibilityWindow{hidden: make(chan struct{}, 2)}
			b := &BarApp{Info: BarInfo{Mode: mode, Output: "screen"}, Window: w, ctx: context.Background(), ready: true}
			logo := "logo"
			open := &bar.State{OsixiaAtoll: "screen", OrganizationLogo: &logo}
			closed := &bar.State{Shown: map[string]bar.Environment{"screen": {}}}
			b.changed(open)
			if NewBarAPI(b).Snapshot().State.OrganizationLogo != nil || open.OrganizationLogo == nil {
				t.Fatal("only the bar needs the logo")
			}
			b.changed(closed)
			for range 10 {
				b.changed(closed)
			}
			select {
			case <-w.hidden:
			case <-time.After(time.Second):
				t.Fatal("window still visible")
			}
			b.changed(closed)
			b.changed(open)
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.updates != 3 || w.shows != 2 || w.hides != 1 {
				t.Fatalf("shows=%d hides=%d updates=%d", w.shows, w.hides, w.updates)
			}
		})
	}
}

// At the start, the veils cover the screens other than that of the window
// of the start, and paint them alone: no veil under the window, no bar, no
// background.
func TestStartShowsOnlyTheOtherVeils(t *testing.T) {
	start := &bar.State{Start: true, OsixiaAtoll: "eDP-1"}
	for _, c := range []struct {
		mode   BarMode
		output string
		shown  bool
	}{
		{ModeVeil, "HDMI-A-1", true},
		{ModeVeil, "eDP-1", false},
		{ModeBar, "HDMI-A-1", false},
		{ModeBackdrop, "HDMI-A-1", false},
	} {
		w := &visibilityWindow{hidden: make(chan struct{}, 1)}
		b := &BarApp{Info: BarInfo{Mode: c.mode, Output: c.output}, Window: w, ctx: context.Background(), ready: true}
		b.changed(start)
		if !c.shown {
			select {
			case <-w.hidden:
			case <-time.After(time.Second):
				t.Fatalf("%s of %s not hidden", c.mode, c.output)
			}
		}
		w.mu.Lock()
		if c.shown && (w.shows != 1 || w.hides != 0) || !c.shown && w.shows != 0 {
			t.Errorf("%s of %s: shows=%d hides=%d", c.mode, c.output, w.shows, w.hides)
		}
		w.mu.Unlock()
	}
}

func TestBarWaitsForFullInterfaceToClose(t *testing.T) {
	for _, output := range []string{"eDP-1", "HDMI-A-1"} {
		w := &visibilityWindow{}
		b := &BarApp{Info: BarInfo{Mode: ModeBar, Output: output}, Window: w, ctx: context.Background()}
		full := &bar.State{OsixiaAtoll: "eDP-1"}
		b.changed(full)
		if w.shows != 0 || w.hides != 1 {
			t.Fatalf("%s: bar visible at launch", output)
		}
		b.changed(&bar.State{})
		b.changed(full)
		b.changed(&bar.State{})
		if w.shows != 2 || w.hides != 2 {
			t.Fatalf("%s: shows=%d hides=%d", output, w.shows, w.hides)
		}
	}
}

// The veils drift with the other screens at the start alone, the
// backgrounds only while seen.
func TestWhichWindowsDriftTogether(t *testing.T) {
	islet := map[string]bar.Environment{"screen": {}}
	for _, c := range []struct {
		mode  BarMode
		state bar.State
		want  int
	}{
		{ModeVeil, bar.State{Start: true}, 1},
		{ModeVeil, bar.State{OsixiaAtoll: "other"}, 0},
		{ModeBackdrop, bar.State{}, 1},
		{ModeBackdrop, bar.State{Shown: islet}, 0},
		{ModeBackdrop, bar.State{Start: true}, 0},
		{ModeBar, bar.State{}, 0},
	} {
		w := &visibilityWindow{}
		b := &BarApp{Info: BarInfo{Mode: c.mode, Output: "screen"}, Window: w, ready: true, snapshot: BarSnapshot{Connected: true, State: c.state}}
		b.woken()
		if w.updates != c.want {
			t.Errorf("%s %+v: woken %d times, want %d", c.mode, c.state, w.updates, c.want)
		}
	}
}

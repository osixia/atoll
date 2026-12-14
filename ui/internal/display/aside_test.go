package display

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/ui/internal/personal"
)

// The screens read at each refresh come from memory; while the space is set
// aside, a choice applies at once and is written at the unlock.
func TestDisplaysWaitForTheUnlock(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(personal.Redirect(dir))
	state := filepath.Join(dir, "space", "displays.json")
	l := &labwcScreens{state: state}
	off := 7
	if err := l.save(saved{ScreenOff: &off}); err != nil {
		t.Fatal(err)
	}
	if err := personal.CloseDoor(context.Background()); err != nil {
		t.Fatal(err)
	}
	opened := false
	t.Cleanup(func() {
		if !opened {
			personal.OpenDoor()
		}
	})
	written, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	later := 12
	if err := l.save(saved{ScreenOff: &later}); err != nil {
		t.Fatalf("choice refused while locked: %v", err)
	}
	if got := l.screenOff(); got != 12 {
		t.Fatalf("screen off %d in memory, want 12", got)
	}
	if now, _ := os.ReadFile(state); string(now) != string(written) {
		t.Fatal("written while the space is set aside")
	}
	personal.OpenDoor()
	opened = true
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := (&labwcScreens{state: state}).screenOff(); got == 12 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not written at the unlock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

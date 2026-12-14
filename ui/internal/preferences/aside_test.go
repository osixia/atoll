package preferences

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/ui/internal/personal"
)

// A write that waits for the disk never holds the readers: the locked
// screen and the bars read the preferences meanwhile.
func TestWriteOutsideTheLockOfTheReaders(t *testing.T) {
	s := Load(filepath.Join(t.TempDir(), "preferences.json"))
	entered, release := make(chan struct{}), make(chan struct{})
	s.file = &personal.Kept{Name: "test", Write: func([]byte) error {
		close(entered)
		<-release
		return nil
	}}
	saved := make(chan error, 1)
	go func() { saved <- s.SetHighContrast(true) }()
	<-entered
	read := make(chan bool, 1)
	go func() { read <- s.HighContrast() }()
	select {
	case on := <-read:
		if !on {
			t.Fatal("high contrast off during its write")
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("a reader waited for the write")
	}
	close(release)
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
}

// The space set aside, a change applies at once and is written at the
// unlock, the last one winning.
func TestWriteWaitsForTheUnlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if err := s.SetHighContrast(false); err != nil {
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
	if err := s.SetHighContrast(true); err != nil {
		t.Fatalf("change refused while locked: %v", err)
	}
	if err := s.SetBatteryPercentage(true); err != nil {
		t.Fatal(err)
	}
	if !s.HighContrast() {
		t.Fatal("high contrast not in memory")
	}
	personal.OpenDoor()
	opened = true
	deadline := time.Now().Add(5 * time.Second)
	for {
		kept := Load(path)
		if kept.HighContrast() && kept.BatteryPercentage() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not written at the unlock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Started while locked, a window takes the defaults without reading the
// space.
func TestLoadWhileLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	if err := Load(path).SetHighContrast(true); err != nil {
		t.Fatal(err)
	}
	if err := personal.CloseDoor(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer personal.OpenDoor()
	if Load(path).HighContrast() {
		t.Fatal("high contrast read while locked")
	}
}

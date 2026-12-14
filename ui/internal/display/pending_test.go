package display

import (
	"os"
	"path/filepath"
	"testing"
)

// An interface restarted while a layout waits brings the previous one back.
func TestPendingLayoutRestoredAtStart(t *testing.T) {
	m := newMemory()
	pending := filepath.Join(t.TempDir(), "pending-layout.json")
	s := onMemory(m, pending)
	before := s.Current().Outputs
	l := Layout{Outputs: settings(before)}
	l.Outputs[0].Enabled = false
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if m.outputs[0].Enabled {
		t.Fatal("layout not applied")
	}
	s.timer.Stop()
	// The interface stops; another starts on the same screens.
	again := onMemory(m, pending)
	if got := again.Current().Outputs; !got[0].Enabled || got[1].X != before[1].X {
		t.Fatalf("previous layout not restored: %+v", got)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("pending layout left on disk")
	}
}

// Kept, reverted or unreadable, nothing comes back at start.
func TestPendingLayoutForgotten(t *testing.T) {
	m := newMemory()
	pending := filepath.Join(t.TempDir(), "pending-layout.json")
	s := onMemory(m, pending)
	l := Layout{Outputs: settings(s.Current().Outputs)}
	l.Outputs[0].Enabled = false
	if err := s.SetLayout(l); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepLayout(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("kept layout still pending")
	}
	if err := os.WriteFile(pending, []byte(`[{"name":"eDP-1","enabled":true,"mode":{"width":1,"height":1}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	onMemory(m, pending)
	if m.outputs[0].Enabled {
		t.Fatal("layout for other screens applied")
	}
}

func onMemory(m *memory, pending string) *Service {
	s := &Service{screens: m, idle: memoryIdle{m}, light: memoryLight{m}, night: memoryNight{m}, pending: pending}
	return s.start()
}

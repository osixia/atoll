package display

import (
	"errors"
	"io/fs"
	"testing"
)

type fakeCopy struct {
	kept bool
	data []byte
}

func (f *fakeCopy) Kept() bool                    { return f.kept }
func (f *fakeCopy) ReadDisplays() ([]byte, error) { return f.data, nil }
func (f *fakeCopy) SaveDisplays(d []byte) error   { f.data = d; return nil }

// On our ISO, the copy at the computer goes to osixia-atoll-agent; none
// kept reads as absent.
func TestComputerCopyByAgent(t *testing.T) {
	f := &fakeCopy{kept: true}
	SetComputerCopy(f)
	t.Cleanup(func() { SetComputerCopy(nil) })
	if _, err := readComputerDisplays(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty copy: %v", err)
	}
	if err := saveComputerDisplays([]byte(`{}`)); err != nil || string(f.data) != `{}` {
		t.Fatalf("saved %q, %v", f.data, err)
	}
	if data, err := readComputerDisplays(); err != nil || string(data) != `{}` {
		t.Fatalf("read %q, %v", data, err)
	}
}

// The start window takes the primary screen the person chose from the copy
// at the computer; anything unknown in it, nothing.
func TestKeptPrimary(t *testing.T) {
	f := &fakeCopy{kept: true, data: []byte(`{"primary":"Dell U2720Q ABC123"}`)}
	SetComputerCopy(f)
	t.Cleanup(func() { SetComputerCopy(nil) })
	if got := KeptPrimary(); got != "Dell U2720Q ABC123" {
		t.Fatalf("kept primary %q", got)
	}
	f.data = []byte(`{"primary":"Dell U2720Q ABC123","other":1}`)
	if got := KeptPrimary(); got != "" {
		t.Fatalf("unknown field taken: %q", got)
	}
}

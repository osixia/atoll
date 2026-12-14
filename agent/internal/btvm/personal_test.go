package btvm

import (
	"os"
	"path/filepath"
	"testing"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
)

// testSpace is an open space of a person, for the store.
func testSpace(t *testing.T) *personalRef {
	t.Helper()
	files, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { files.Close() })
	ref := &personalRef{}
	var f personaldir.Files = files
	ref.files.Store(&f)
	return ref
}

const (
	keyboardInfo = "[General]\nName=Clavier\nServices=00001124-0000-1000-8000-00805f9b34fb;\n"
	headsetInfo  = "[General]\nName=Casque\nServices=0000110b-0000-1000-8000-00805f9b34fb;\n"
)

// The keyboards and mice stay at the computer, to type the secret; the
// headsets are the person's, in their space, given once it opens.
func TestPersonalDevices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bluetooth.pb")
	m := &Manager{Store: Store{Path: path}}
	files, err := personaldir.Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	m.Reload(files)
	m.keep(&btvmv1.Keys{Address: "AA:BB:CC:DD:EE:00", Stored: []*btvmv1.Stored{
		{Address: "AA:BB:CC:DD:EE:01", Info: []byte(keyboardInfo)},
		{Address: "AA:BB:CC:DD:EE:02", Info: []byte(headsetInfo)},
	}})
	computer, err := Store{Path: path}.load()
	if err != nil || computer.Keys == nil || len(computer.Keys.Stored) != 1 || computer.Keys.Stored[0].Address != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("computer: %v, %v", computer, err)
	}
	m.Reload(personaldir.Closed{})
	if len(m.keys.Stored) != 1 {
		t.Fatalf("closed: %v", m.keys.Stored)
	}
	m.Reload(files)
	if len(m.keys.Stored) != 2 {
		t.Fatalf("open again: %v", m.keys.Stored)
	}
	// Off is the person's: kept in their space, never at the computer.
	if err := m.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	if computer, _ := (Store{Path: path}).load(); computer.Off {
		t.Fatal("off kept at the computer")
	}
	m.Reload(personaldir.Closed{})
	if !m.enabled {
		t.Fatal("off before the space opens")
	}
	m.Reload(files)
	if m.enabled {
		t.Fatal("off of the person lost")
	}
}

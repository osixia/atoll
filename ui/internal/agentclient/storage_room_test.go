package agentclient

import (
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestStorageRoom(t *testing.T) {
	r := storageRoom(&agentv1.StorageRoom{Level: agentv1.StorageRoom_LEVEL_FULL, FreeBytes: 1_500_000_000, OwnSpace: true,
		PausedIslets: []string{"islet-00000001", "../x", "islet-00000001"}})
	if r.Level != "full" || r.Free != 1_500_000_000 || !r.OwnSpace || !slices.Equal(r.Paused, []string{"islet-00000001"}) {
		t.Fatalf("%+v", r)
	}
	// Without a known level, no amount: nothing is said of it.
	for _, s := range []*agentv1.StorageRoom{nil, {FreeBytes: 5, OwnSpace: true}, {Level: 9, FreeBytes: 5}} {
		if r := storageRoom(s); r.Level != "" || r.Free != 0 || r.OwnSpace {
			t.Fatalf("%+v", r)
		}
	}
	c := &Client{room: r}
	if c.StorageRoom().Level != "" {
		t.Fatal("told while the agent does not answer")
	}
	c.state.Available = true
	if c.StorageRoom().Level != "full" {
		t.Fatal("not told")
	}
	a, b := c.observe(), c.observe()
	b.room.Free++
	if notify, _ := a.changes(&b, false); !notify {
		t.Fatal("a change not told")
	}
}

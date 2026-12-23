package agentclient

import (
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// StorageRoom is the room left on the computer as osixia-atoll-agent decides
// of it (ARCHITECTURE.md 11.2.3): Level "" (nothing to say), "low" (little
// left) or "full" (almost none, the islets paused).
type StorageRoom struct {
	Level string `json:"level"`
	// Free are the bytes left, rounded, with a level only; OwnSpace, it is
	// the space of the person that lacks room, not the computer.
	Free     uint64 `json:"free"`
	OwnSpace bool   `json:"ownSpace"`
	// Unreadable: the room could not be read.
	Unreadable bool `json:"unreadable"`
	// Paused are the islets paused for want of room, not opened since.
	Paused []string `json:"paused"`
	// UpdateWaits: an update refused for want of room; no longer, one fits.
	UpdateWaits bool `json:"-"`
}

func (r StorageRoom) equal(o StorageRoom) bool {
	return r.Level == o.Level && r.Free == o.Free && r.OwnSpace == o.OwnSpace && r.Unreadable == o.Unreadable && r.UpdateWaits == o.UpdateWaits && slices.Equal(r.Paused, o.Paused)
}

// storageRoom keeps what is valid of the room the agent gives.
func storageRoom(s *agentv1.StorageRoom) StorageRoom {
	r := StorageRoom{Unreadable: s.GetUnreadable(), UpdateWaits: s.GetUpdateWaits()}
	switch s.GetLevel() {
	case agentv1.StorageRoom_LEVEL_LOW:
		r.Level = "low"
	case agentv1.StorageRoom_LEVEL_FULL:
		r.Level = "full"
	}
	if r.Level != "" {
		r.Free, r.OwnSpace = s.GetFreeBytes(), s.GetOwnSpace()
	}
	for _, id := range s.GetPausedIslets() {
		if len(r.Paused) < maxIsletAnswers && validIslet.MatchString(id) && !slices.Contains(r.Paused, id) {
			r.Paused = append(r.Paused, id)
		}
	}
	return r
}

// StorageRoom gives the room left; nothing while the agent does not answer.
func (c *Client) StorageRoom() StorageRoom {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return StorageRoom{}
	}
	r := c.room
	r.Paused = slices.Clone(r.Paused)
	return r
}

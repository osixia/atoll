package envlist

import (
	"encoding/json"
	"errors"

	"github.com/osixia/atoll/contracts/strictjson"
)

// Restore gives the list for a version of Atoll that refuses left, written
// by a later one, from before, the list it had itself left (ARCHITECTURE.md
// 13.3, « État d’Atoll et retour arrière »). No islet of before comes back
// once left no longer has it, and none only left has is added. What an
// islet stands on now is on its disk: left tells it, read without what this
// version does not know. It reports whether left could be read so; else
// before alone counts, no islet taken as never used: an update would erase
// it.
func Restore(before, left []byte) ([]byte, bool, error) {
	var old, now file
	if err := strictjson.Unmarshal(before, &old); err != nil || old.Version != version {
		return nil, false, errors.New("environment list: invalid copy")
	}
	if json.Unmarshal(left, &now) != nil || now.Version != version || len(now.Entries) == 0 || check(now.Entries) != nil || checkWithdrawn(now.Entries, now.Withdrawn, now.Erased) != nil {
		for i := range old.Entries {
			old.Entries[i].Fresh = false
		}
		data, err := json.Marshal(old)
		return data, false, err
	}
	kept := map[string]Entry{}
	for _, e := range now.Entries {
		kept[e.ID] = e
	}
	entries := []Entry{}
	for _, e := range old.Entries {
		if current, ok := kept[e.ID]; ok && current.Islet == e.Islet && current.Person == e.Person {
			entries = append(entries, current)
		}
	}
	data, err := json.Marshal(file{Version: version, Entries: entries, Withdrawn: now.Withdrawn, Erased: now.Erased})
	return data, true, err
}

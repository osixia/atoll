package isletupdate

import (
	"encoding/json"
	"time"
)

// Restore gives the history for a version of the system that refuses left,
// written by a later one, from before, the history it had itself left
// (ARCHITECTURE.md 13.3, « État d’Atoll et retour arrière »). returned,
// when the administrator asked for the return, is its record, for its start to be
// confirmed as any trial; nil for a trial that failed, which before records
// as prepared. The replacements under way are those of left, when it reads
// without what this version does not know, which it reports.
func Restore(before, left []byte, returned *Boot) ([]byte, bool, error) {
	old, err := decodeState(before)
	if err != nil {
		return nil, false, err
	}
	raw, sure := stateFile{}, false
	if json.Unmarshal(left, &raw) == nil && raw.Version == stateVersion {
		// Checked as this version reads its own.
		if known, err := json.Marshal(raw); err == nil {
			if now, err := decodeState(known); err == nil {
				old.Pending, sure = now.Pending, true
				// The age of the system is never made younger.
				if returned != nil {
					old.Boot.Since = now.Boot.Since
				}
			}
		}
	}
	if returned != nil {
		b := *returned
		b.Since = max(old.Boot.Since, 1)
		if !b.valid() {
			return nil, false, ErrState
		}
		old.Boot = b
	}
	data, err := json.Marshal(old)
	if err == nil && len(data) > maxStateFile {
		err = ErrState
	}
	return data, sure, err
}

// ReturnedTo is the record of a return from the version from to the one of
// commit now running in slot.
func ReturnedTo(now time.Time, version, commit, slot, from string) *Boot {
	return &Boot{Version: version, Commit: commit, Slot: slot, From: from, ReadyUnix: max(now.Unix(), 1), ReadyBoot: "restored"}
}

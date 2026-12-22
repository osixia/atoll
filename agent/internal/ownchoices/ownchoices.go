// Package ownchoices clears, in the space of a person, the choices the
// interface keeps for her of the settings the MDM locked for everyone
// (ARCHITECTURE.md 8.2, « Qui verrouille »): relaxed later, such a setting
// starts again from what the MDM gives. osixia-atoll-agent does it as the
// vault opens, before the interface reads them.
//
// The file is the person's, which she may change: root reaches it by a
// descriptor opened without following any link, reads strictly a small
// regular file of her account alone, and puts a new one in its place, hers,
// written whole, never writing into hers.
package ownchoices

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// PreferencesName is the file of the preferences of the interface at the
// top of the space (ui preferences.DefaultPath).
const PreferencesName = "preferences.json"

// maxPreferences bounds the file read.
const maxPreferences = 1 << 20

// chosenField lists the settings the person chose herself, over what the
// policy proposes (ui preferences.Chosen), by the key of the policy.
const chosenField = "chosen"

// preferenceFields gives, for a setting of the policy, the fields of the
// preferences that keep the person's value of it; a setting chosen whose
// value is kept elsewhere (the keyboard, the mouse, the sound, the screen)
// has its mark alone, which cleared lets the policy set it again. The home
// order keeps both of its settings in one field (homeOrderParts). The
// automatic backups of the islets keep both of their parts in one choice
// for each islet, which goes whole when either part is locked: the MDM
// locks for the whole computer, so the choices of every islet go.
var preferenceFields = map[string][]string{
	"batteryPercentage": {"batteryPercentage"},
	"wavesHidden":       {"wavesHidden"},
	"wavesStill":        {"wavesStill"},
	"homeCards":         {"homeCards"},
	"askDevices":        {"askDevices"},
	"screenReader":      {"screenReader"},
	"screenReaderSpeed": {"voiceSpeed"},
	"highContrast":      {"highContrast"},
	"startupSound":      {"startupSoundOff"},
	"defaultIslet":      {"defaultIslet"},
	// Both parts are in one choice per islet: either locked clears it all.
	"automaticBackups":     {"environmentBackups"},
	"automaticBackupsKept": {"environmentBackups"},
}

// homeOrderParts gives the part of the home order each of its settings
// keeps.
var homeOrderParts = map[string]string{
	"homeGroupOrder":       "archipelagos",
	"homeEnvironmentOrder": "environments",
}

// Preferences clears from the preferences of the space at space, of the
// account uid, the choices of keys, settings of the policy; it gives those
// it found, sorted. No file, or one the interface would not read, has none.
// A cut leaves the former file or the new one, whole.
func Preferences(space string, uid int, keys []string) ([]string, error) {
	if !filepath.IsAbs(space) {
		return nil, errors.New("ownchoices: relative space")
	}
	base, err := noLinks(unix.AT_FDCWD, space, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer unix.Close(base)
	if _, err := owned(base, uid, true); err != nil {
		return nil, err
	}
	fd, err := noLinks(base, PreferencesName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), PreferencesName)
	defer f.Close()
	st, err := owned(fd, uid, false)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPreferences+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPreferences {
		return nil, errors.New("ownchoices: preferences too large")
	}
	next, cleared, ok := without(data, keys)
	if !ok || len(cleared) == 0 {
		return nil, nil
	}
	if err := replace(base, next, uid, int(st.Gid)); err != nil {
		return nil, err
	}
	return cleared, nil
}

// without is data without the choices of keys, and those it had; not ok
// for a file the interface would not read either (its defaults apply).
func without(data []byte, keys []string) ([]byte, []string, bool) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil || doc == nil {
		return nil, nil, false
	}
	var chosen []string
	if raw, ok := doc[chosenField]; ok && json.Unmarshal(raw, &chosen) != nil {
		chosen = nil
	}
	var order map[string]json.RawMessage
	if raw, ok := doc["homeOrder"]; ok && json.Unmarshal(raw, &order) != nil {
		order = nil
	}
	var cleared []string
	for _, key := range keys {
		found := slices.Contains(chosen, key)
		chosen = slices.DeleteFunc(chosen, func(k string) bool { return k == key })
		for _, field := range preferenceFields[key] {
			if _, ok := doc[field]; ok {
				delete(doc, field)
				found = true
			}
		}
		if part, ok := homeOrderParts[key]; ok && order != nil {
			if raw, ok := order[part]; ok && string(raw) != "null" && string(raw) != "[]" {
				order[part] = json.RawMessage("[]")
				found = true
			}
		}
		if found && !slices.Contains(cleared, key) {
			cleared = append(cleared, key)
		}
	}
	if len(cleared) == 0 {
		return nil, nil, true
	}
	if len(chosen) == 0 {
		delete(doc, chosenField)
	} else if raw, err := json.Marshal(chosen); err == nil {
		doc[chosenField] = raw
	}
	if order != nil {
		if raw, err := json.Marshal(order); err == nil {
			doc["homeOrder"] = raw
		}
	}
	next, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, false
	}
	slices.Sort(cleared)
	return next, cleared, true
}

// replace puts data in place of the preferences in base, a new file of the
// account uid and the group gid: written aside, flushed, then renamed.
func replace(base int, data []byte, uid, gid int) error {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	partial := ".preferences-" + hex.EncodeToString(b)
	fd, err := unix.Openat(base, partial, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), partial)
	done := false
	defer func() {
		f.Close()
		if !done {
			_ = unix.Unlinkat(base, partial, 0)
		}
	}()
	if os.Geteuid() != uid {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat(base, partial, base, PreferencesName); err != nil {
		return err
	}
	done = true
	return unix.Fsync(base)
}

// noLinks opens path with no link anywhere on it.
func noLinks(dirfd int, path string, flags uint64) (int, error) {
	return unix.Openat2(dirfd, path, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}

// owned refuses fd unless it is of the account uid, a directory or a
// regular file with no other name as wanted.
func owned(fd, uid int, dir bool) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return st, err
	}
	kind := st.Mode & unix.S_IFMT
	switch {
	case dir && kind != unix.S_IFDIR, !dir && kind != unix.S_IFREG:
		return st, errors.New("ownchoices: not the kind expected")
	case int(st.Uid) != uid:
		return st, errors.New("ownchoices: of another account")
	case !dir && st.Nlink != 1:
		return st, errors.New("ownchoices: a file with other names")
	}
	return st, nil
}
